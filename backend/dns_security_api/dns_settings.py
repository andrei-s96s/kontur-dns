from __future__ import annotations

import json
import os
import re
from ipaddress import ip_address, ip_network
from pathlib import Path
from secrets import compare_digest
from tempfile import NamedTemporaryFile
from threading import Lock, RLock
from time import time
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID, NAMESPACE_URL, uuid4, uuid5

from fastapi import APIRouter, Cookie, Header, HTTPException
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from dns_security_policy.normalize import normalize_domain

from . import storage

STATE = Path("/var/lib/dns-config")
STATUS = Path("/var/lib/dns-status")
MANAGED_STATUS = STATUS / "managed-records.json"
SNAPSHOT = STATE / "settings.json"
CACHE_REQUEST = STATE / "cache-flush.json"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ZONE_OWNER_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", re.IGNORECASE | re.ASCII)
router = APIRouter(prefix="/api/v1/dns", tags=["DNS"])
cache_lock = Lock()
settings_lock = RLock()


def normalize_zone(value: str, *, allow_service_labels: bool = False) -> str:
    value = normalize_domain(value)
    pattern = ZONE_OWNER_LABEL if allow_service_labels else LABEL
    if len(value) > 253 or any(pattern.fullmatch(label) is None for label in value.split(".")):
        raise ValueError("invalid DNS name")
    return value


class Server(BaseModel):
    address: str
    port: int = Field(default=53, ge=1, le=65535)

    @field_validator("address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        addr = ip_address(value.strip())
        if addr.is_unspecified or addr.is_multicast or "%" in str(addr):
            raise ValueError("specify a unicast IP address without a scope ID")
        return str(addr)

    @model_validator(mode="after")
    def disallow_self(self):
        addr = ip_address(self.address)
        if self.port == 5354 and (addr.is_loopback or getattr(addr, "ipv4_mapped", None)
                                  and addr.ipv4_mapped.is_loopback):
            raise ValueError("upstream points to this resolver")
        if self.port == 53 and str(getattr(addr, "ipv4_mapped", None) or addr) == os.getenv("DNS_SECURITY_DNS_LAN_IP"):
            raise ValueError("upstream points to this resolver")
        return self


class UpstreamServer(Server):
    transport: Literal["auto", "udp", "tcp", "udp_tcp", "udp_tcp_parallel", "dot", "doh", "doq"] = "auto"
    tls_name: str = Field(default="", max_length=253)
    doh_path: str = Field(default="/dns-query", max_length=1024)
    priority: Literal["primary", "backup"] = "primary"

    @model_validator(mode="before")
    @classmethod
    def default_transport_port(cls, data):
        if isinstance(data, dict) and "port" not in data and isinstance(data.get("transport"), str):
            return {**data, "port": {"dot": 853, "doh": 443, "doq": 853}.get(data["transport"], 53)}
        return data

    @model_validator(mode="after")
    def validate_tls(self):
        if self.transport in {"dot", "doh", "doq"}:
            name = self.tls_name.strip() or self.address
            if "%" in name:
                raise ValueError("TLS name must not contain an address scope")
            try:
                self.tls_name = str(ip_address(name))
            except ValueError:
                self.tls_name = normalize_zone(name)
        if self.transport == "doh" and not re.fullmatch(r"/[A-Za-z0-9._~!$&'()*+,;=:@/-]*", self.doh_path):
            raise ValueError("DoH path must be an absolute URL path without query or fragment")
        return self


class Forwarding(BaseModel):
    zone: str
    servers: list[Server] = Field(min_length=1, max_length=8)
    recursive: bool = True
    unsigned_zone: bool = False

    @field_validator("zone")
    @classmethod
    def validate_zone(cls, value: str) -> str:
        zone = normalize_zone(value, allow_service_labels=True)
        if zone == "lab.test" or zone.endswith(".lab.test"):
            raise ValueError("lab.test is reserved for local records")
        return zone


class Cache(BaseModel):
    packet_enabled: bool = True
    packet_entries: int = Field(default=500_000, ge=10_000, le=2_000_000)
    record_entries: int = Field(default=1_000_000, ge=10_000, le=4_000_000)
    record_ttl: int = Field(default=86400, ge=15, le=604800)
    negative_ttl: int = Field(default=60, ge=0, le=3600)
    refresh_on_ttl_perc: int = Field(default=0, ge=0, le=100)
    serve_stale_seconds: int = Field(default=0, ge=0, le=86400, multiple_of=30)
    packet_exclusions: list[str] = Field(default_factory=list, max_length=20000)

    @field_validator("packet_exclusions")
    @classmethod
    def validate_exclusions(cls, domains: list[str]) -> list[str]:
        return list(dict.fromkeys(normalize_zone(domain) for domain in domains))


class ListSubscription(BaseModel):
    url: str = Field(min_length=1, max_length=512)
    enabled: bool = True
    refresh_hours: int = Field(default=24, ge=1, le=168)

    @field_validator("url")
    @classmethod
    def https_only(cls, value: str) -> str:
        value = value.strip()
        address = urlsplit(value)
        if (address.scheme != "https" or not address.hostname or address.username is not None
                or address.password is not None or address.port not in {None, 443}
                or address.fragment or any(ord(char) < 33 or ord(char) > 126 for char in value)):
            raise ValueError("use a public HTTPS URL without credentials or a fragment")
        return value


class BlocklistFeed(ListSubscription):
    name: str = Field(min_length=1, max_length=64)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value or not value.isprintable() or len(value.encode()) > 100:
            raise ValueError("invalid feed name")
        return value


class DomainCategory(BaseModel):
    name: str = Field(min_length=1, max_length=48)
    domains: list[str] = Field(default_factory=list, max_length=20000)
    subscription: ListSubscription | None = None
    block: bool = False

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value or not value.isprintable() or len(value.encode()) > 100:
            raise ValueError("invalid category name")
        return value

    @field_validator("domains")
    @classmethod
    def validate_domains(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(normalize_zone(domain) for domain in values))

    @model_validator(mode="after")
    def has_domains_or_subscription(self):
        if not self.domains and self.subscription is None:
            raise ValueError("add domains or a category subscription")
        return self


class LocalRecord(BaseModel):
    name: str
    address: str
    ttl: int = Field(default=300, ge=1, le=86400)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        name = normalize_zone(value)
        if name == "blocked.lab.test":
            raise ValueError("name is reserved for the demonstration block page")
        return name

    @field_validator("address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        address = ip_address(value.strip())
        if "%" in str(address):
            raise ValueError("an IPv6 scope is not valid in an AAAA record")
        return str(address)


class ZoneRecord(BaseModel):
    owner: str = "@"
    kind: Literal["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SRV", "TXT"]
    content: str = Field(min_length=1, max_length=2048)
    ttl: int = Field(default=300, ge=1, le=86400)
    health_check_port: int | None = Field(default=None, ge=1, le=65535)

    @field_validator("owner")
    @classmethod
    def validate_owner(cls, value: str) -> str:
        value = value.strip().rstrip(".")
        if value == "@":
            return value
        labels = value.split(".")
        if not value or len(value) > 253 or any(not ZONE_OWNER_LABEL.fullmatch(label) for label in labels):
            raise ValueError("use @ or a relative DNS owner such as www or _sip._tcp")
        return value.lower()

    @field_validator("content")
    @classmethod
    def validate_content(cls, value: str) -> str:
        value = value.strip()
        if not value or any(ord(char) < 32 or ord(char) == 127 for char in value) or ";" in value or "#" in value:
            raise ValueError("DNS record data must be a single safe value")
        return value

    @model_validator(mode="after")
    def validate_record(self):
        if self.health_check_port is not None and self.kind not in {"A", "AAAA"}:
            raise ValueError("TCP health checks are supported only for A and AAAA records")
        if self.kind in {"A", "AAAA"}:
            address = ip_address(self.content)
            if address.version != (4 if self.kind == "A" else 6) or "%" in str(address):
                raise ValueError("record type must match its IP address")
            self.content = str(address)
        elif self.kind in {"CNAME", "NS", "PTR"}:
            self.content = normalize_zone(self.content)
        elif self.kind == "MX":
            fields = self.content.split()
            if len(fields) != 2 or not fields[0].isdigit() or not 0 <= int(fields[0]) <= 65535:
                raise ValueError("MX data must be priority and target, for example: 10 mail.example.net")
            self.content = f"{int(fields[0])} {normalize_zone(fields[1])}"
        elif self.kind == "SRV":
            fields = self.content.split()
            if (len(fields) != 4 or any(not field.isdigit() for field in fields[:3])
                    or any(int(field) > 65535 for field in fields[:3])):
                raise ValueError("SRV data must be priority, weight, port and target")
            self.content = " ".join([*fields[:3], normalize_zone(fields[3])])
        elif self.kind == "TXT":
            if len(self.content.encode()) > 1024:
                raise ValueError("TXT value must be no longer than 1024 bytes")
        return self


class AuthoritativeZone(BaseModel):
    name: str
    ttl: int = Field(default=300, ge=1, le=86400)
    nameserver: str = ""
    responsible: str = ""
    serial: int = Field(default_factory=lambda: int(time()), ge=1, le=4294967295)
    refresh: int = Field(default=604800, ge=1, le=2147483647)
    retry: int = Field(default=86400, ge=1, le=2147483647)
    expire: int = Field(default=2419200, ge=1, le=2147483647)
    minimum_ttl: int = Field(default=604800, ge=1, le=2147483647)
    records: list[ZoneRecord] = Field(default_factory=list, max_length=2000)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        zone = normalize_zone(value)
        if zone == "lab.test" or zone.endswith(".lab.test"):
            raise ValueError("lab.test is reserved for the demonstration zone")
        return zone

    @model_validator(mode="after")
    def validate_soa(self):
        self.nameserver = normalize_zone(self.nameserver or f"ns1.{self.name}")
        self.responsible = normalize_zone(self.responsible or f"hostmaster.{self.name}")
        return self


def client_networks(values: list[str]) -> list[str]:
    if any("%" in value for value in values):
        raise ValueError("use client IP addresses or CIDR networks without zone IDs")
    return list(dict.fromkeys(str(ip_network(value.strip(), strict=False)) for value in values))


class FilterProfile(BaseModel):
    id: UUID
    name: str = Field(min_length=1, max_length=48)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value or not value.isprintable() or len(value.encode()) > 96:
            raise ValueError("invalid client group or profile name")
        return value


class ClientGroup(FilterProfile):
    networks: list[str] = Field(min_length=1, max_length=64)
    profile_id: UUID

    _normalize_networks = field_validator("networks")(client_networks)


class DnsRule(BaseModel):
    id: UUID | None = None
    name: str = Field(min_length=1, max_length=48)
    target_type: Literal["domain", "category", "any"] = "domain"
    target: str = Field(default="", max_length=253)
    source_networks: list[str] = Field(default_factory=list, max_length=64)
    profile_id: UUID | None = None
    qtype: Literal["", "A", "AAAA", "CNAME", "MX", "NS", "PTR", "TXT", "SRV", "HTTPS", "SVCB"] = ""
    action: Literal["allow", "block", "monitor", "log_continue"]
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value or not value.isprintable() or len(value.encode()) > 96:
            raise ValueError("invalid rule name")
        return value

    @field_validator("source_networks")
    @classmethod
    def validate_networks(cls, values: list[str]) -> list[str]:
        return client_networks(values)

    @model_validator(mode="after")
    def validate_target(self):
        if self.profile_id and self.source_networks:
            raise ValueError("a rule can target a client profile or IP networks")
        self.target = self.target.strip()
        if self.target_type == "domain":
            self.target = normalize_zone(self.target)
        elif self.target_type == "category" and not self.target:
            raise ValueError("select a domain category")
        elif self.target_type == "any":
            self.target = ""
        return self


class GeoBlocking(BaseModel):
    enabled: bool = False
    countries: list[str] = Field(default_factory=list, max_length=12)

    @field_validator("countries")
    @classmethod
    def validate_countries(cls, values: list[str]) -> list[str]:
        normalized = [value.strip().upper() for value in values]
        if any(not re.fullmatch(r"[A-Z]{2}", value) for value in normalized):
            raise ValueError("use two-letter ISO country codes")
        return list(dict.fromkeys(normalized))


class DgaProtection(BaseModel):
    enabled: bool = False
    review_threshold: float = Field(default=0.85, ge=0.50, le=0.99)
    block_threshold: float = Field(default=0.95, ge=0.50, le=0.99)

    @model_validator(mode="after")
    def ordered_thresholds(self):
        if self.review_threshold >= self.block_threshold:
            raise ValueError("the review threshold must be lower than the block threshold")
        return self


class RebindingProtection(BaseModel):
    enabled: bool = False
    trusted_zones: list[str] = Field(default_factory=list, max_length=128)

    @field_validator("trusted_zones")
    @classmethod
    def normalize_trusted_zones(cls, zones: list[str]) -> list[str]:
        return list(dict.fromkeys(normalize_zone(zone) for zone in zones))


class ClientTransports(BaseModel):
    dot: bool = False
    doh: bool = False


class ClientLimits(BaseModel):
    per_ip: int = Field(default=0, ge=0, le=100000)
    per_subnet: int = Field(default=0, ge=0, le=100000)
    subnet_prefix: int = Field(default=24, ge=8, le=32)


class TemporaryException(BaseModel):
    domain: str
    expires_at: int = Field(strict=True, ge=1, le=253402300799)

    @field_validator("domain")
    @classmethod
    def normalized(cls, value):
        return normalize_zone(value)


class Settings(BaseModel):
    temporary_allowlist: list[TemporaryException] = Field(default_factory=list, max_length=256)

    def active_allowlist(self, now=None):
        now = time() if now is None else now
        return (*self.allowlist, *(item.domain for item in self.temporary_allowlist if item.expires_at > now))

    @field_validator("temporary_allowlist")
    @classmethod
    def unique_exceptions(cls, items):
        if len({item.domain for item in items}) != len(items):
            raise ValueError("duplicate temporary exception")
        return items

    client_transports: ClientTransports = Field(default_factory=ClientTransports)
    client_limits: ClientLimits = Field(default_factory=ClientLimits)
    upstreams: list[UpstreamServer] = Field(default_factory=list, max_length=8)
    upstream_mode: Literal["balanced", "parallel"] = "balanced"
    single_label_forwarder: Server | None = None
    single_label_suffix: str = Field(default="", max_length=253)
    forwarding: list[Forwarding] = Field(default_factory=list, max_length=128)
    authoritative_zones: list[AuthoritativeZone] = Field(default_factory=list, max_length=64)
    blacklist: list[str] = Field(default_factory=lambda: ["ads.example.org"], max_length=20_000)
    feeds: list[BlocklistFeed] = Field(default_factory=list, max_length=8)
    allowlist: list[str] = Field(default_factory=list, max_length=20000)
    local_records: list[LocalRecord] = Field(default_factory=list, max_length=2000)
    categories: list[DomainCategory] = Field(default_factory=list, max_length=64)
    filter_profiles: list[FilterProfile] = Field(default_factory=list, max_length=32)
    client_groups: list[ClientGroup] = Field(default_factory=list, max_length=64)
    rules: list[DnsRule] = Field(default_factory=list, max_length=128)
    blocking_enabled: bool = True
    blocking_response: Literal["nxdomain", "refused"] = "nxdomain"
    cache: Cache = Field(default_factory=Cache)
    log_queries: bool = False
    geo_blocking: GeoBlocking = Field(default_factory=GeoBlocking)
    rebinding: RebindingProtection = Field(default_factory=RebindingProtection)
    dga: DgaProtection = Field(default_factory=DgaProtection)

    @field_validator("blacklist", "allowlist")
    @classmethod
    def validate_domain_list(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(normalize_zone(value) for value in values))

    @model_validator(mode="after")
    def distinct_zones(self):
        # Existing snapshots have no IDs. Derive one reproducibly, then persist it
        # on the next save; explicit IDs survive edits and priority changes.
        for index, rule in enumerate(self.rules):
            if rule.id is None:
                excluded = {"id"} if rule.profile_id else {"id", "profile_id"}
                identity = json.dumps(rule.model_dump(mode="json", exclude=excluded), sort_keys=True,
                                      ensure_ascii=False, separators=(",", ":"))
                rule.id = uuid5(NAMESPACE_URL, f"kontur-dns/rule/{index}/{identity}")
        if len({rule.id for rule in self.rules}) != len(self.rules):
            raise ValueError("DNS rule IDs must be unique")
        for items in (self.filter_profiles, self.client_groups):
            if len({item.id for item in items}) != len(items) or len({item.name.casefold() for item in items}) != len(items):
                raise ValueError("client group and filter profile IDs and names must be unique")
        profiles = {profile.id for profile in self.filter_profiles}
        if any(group.profile_id not in profiles for group in self.client_groups) or any(
            rule.profile_id and rule.profile_id not in profiles for rule in self.rules
        ):
            raise ValueError("client groups and DNS rules must reference an existing filter profile")
        networks = [network for group in self.client_groups for network in group.networks]
        if len(set(networks)) != len(networks):
            raise ValueError("the same client subnet cannot belong to multiple groups")
        if len({(server.address, server.port, server.transport,
                 server.tls_name if server.transport in {"dot", "doh", "doq"} else "",
                 server.doh_path if server.transport == "doh" else "") for server in self.upstreams}) != len(self.upstreams):
            raise ValueError("upstream endpoints must be unique")
        if self.upstream_mode != "parallel" and any(server.transport != "auto" for server in self.upstreams):
            raise ValueError("explicit upstream transports require parallel upstream mode")
        if any(server.priority == "backup" for server in self.upstreams):
            if self.upstream_mode != "parallel":
                raise ValueError("backup upstreams require parallel upstream mode")
            if not any(server.priority == "primary" for server in self.upstreams):
                raise ValueError("configure at least one primary upstream")
        if self.single_label_suffix:
            self.single_label_suffix = normalize_zone(self.single_label_suffix)
            if self.single_label_forwarder and not any(
                route.zone == self.single_label_suffix and route.servers == [self.single_label_forwarder]
                for route in self.forwarding
            ):
                raise ValueError("single-label suffix needs an exact forwarding zone with the same DNS server")
        if self.single_label_forwarder and (self.upstream_mode != "parallel" or not self.upstreams):
            raise ValueError("single-label forwarding requires parallel default upstreams")
        if len({rule.zone for rule in self.forwarding}) != len(self.forwarding):
            raise ValueError("forwarding zones must be unique")
        if len({zone.name for zone in self.authoritative_zones}) != len(self.authoritative_zones):
            raise ValueError("authoritative zone names must be unique")
        if {zone.name for zone in self.authoritative_zones} & {rule.zone for rule in self.forwarding}:
            raise ValueError("a zone cannot be authoritative and forwarded at the same time")
        if sum(record.health_check_port is not None for zone in self.authoritative_zones for record in zone.records) > 64:
            raise ValueError("at most 64 managed DNS records can have TCP health checks")
        for zone in self.authoritative_zones:
            keys = [(record.owner, record.kind, record.content) for record in zone.records]
            if len(set(keys)) != len(keys):
                raise ValueError("zone records must be unique")
            rrset_ttls: dict[tuple[str, str], int] = {}
            managed_rrsets = {(record.owner, record.kind) for record in zone.records if record.health_check_port is not None}
            for record in zone.records:
                key = (record.owner, record.kind)
                if key in rrset_ttls and rrset_ttls[key] != record.ttl:
                    raise ValueError("records in the same DNS RRset must use the same TTL")
                rrset_ttls[key] = record.ttl
                if key in managed_rrsets and record.ttl > 60:
                    raise ValueError("managed A/AAAA RRsets must use TTL of 60 seconds or less")
            aliases = {record.owner for record in zone.records if record.kind == "CNAME"}
            if "@" in aliases:
                raise ValueError("the zone apex already contains SOA and NS records and cannot be a CNAME")
            if len([record for record in zone.records if record.kind == "CNAME"]) != len(aliases):
                raise ValueError("a CNAME owner must have exactly one target")
            if any(record.owner in aliases and record.kind != "CNAME" for record in zone.records):
                raise ValueError("CNAME records cannot share an owner with other record types")
            if any(len(record.owner + "." + zone.name) > 253 for record in zone.records if record.owner != "@"):
                raise ValueError("a complete record owner must be no longer than 253 characters")
            if any(f"{owner}.{zone.name}" == zone.nameserver for owner in aliases):
                raise ValueError("the zone nameserver cannot be a CNAME")
        records = {(row.name, row.address) for row in self.local_records}
        if len(records) != len(self.local_records):
            raise ValueError("local DNS records must be unique by name and address")
        ttls = {}
        for row in self.local_records:
            key = (row.name, ip_address(row.address).version)
            if ttls.setdefault(key, row.ttl) != row.ttl:
                raise ValueError("records with the same name and type must have the same TTL")
        if len({feed.url for feed in self.feeds}) != len(self.feeds):
            raise ValueError("blocklist URLs must be unique")
        if len({category.name.casefold() for category in self.categories}) != len(self.categories):
            raise ValueError("category names must be unique")
        if len({rule.name.casefold() for rule in self.rules}) != len(self.rules):
            raise ValueError("DNS rule names must be unique")
        category_names = {category.name for category in self.categories}
        if any(rule.target_type == "category" and rule.target not in category_names for rule in self.rules):
            raise ValueError("DNS rules must reference an existing category")
        if sum(len(category.domains) for category in self.categories) > 40000:
            raise ValueError("domain categories are limited to 40000 entries in total")
        sources = {feed.url for feed in self.feeds}
        sources.update(group.subscription.url for group in self.categories if group.subscription)
        if len(sources) > 16:
            raise ValueError("at most 16 distinct list URLs are allowed")
        return self


class Snapshot(BaseModel):
    revision: str
    settings: Settings


class CacheFlushRequest(BaseModel):
    domain: str

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        return normalize_zone(value)


class CacheFlushOperation(CacheFlushRequest):
    id: str


def initial() -> Snapshot:
    upstreams = []
    forwarding = []
    for assignment in os.getenv("DNS_FORWARD_ZONES_RECURSE", "").split(","):
        if not assignment.strip():
            continue
        zone, _, values = assignment.strip().partition("=")
        servers = []
        for value in values.split(";"):
            address = value.strip()
            port = 53
            try:
                ip_address(address)
            except ValueError:
                address, _, port_text = address.rpartition(":")
                address = address.strip("[]")
                port = int(port_text)
            servers.append((UpstreamServer if zone == "." else Server)(address=address, port=port))
        if zone == ".":
            upstreams = servers
        else:
            forwarding.append(Forwarding(zone=zone, servers=servers))
    return Snapshot(revision="initial", settings=Settings(upstreams=upstreams, forwarding=forwarding))


def has_admin_access(token: str) -> bool:
    expected = storage.SETUP_TOKEN.read_text(encoding="utf-8").strip().encode()
    return compare_digest(token.encode(), expected)


def require_setup_token(token: str) -> None:
    if not has_admin_access(token):
        raise HTTPException(status_code=403, detail="invalid_setup_token")


def read_status() -> dict:
    try:
        current = json.loads((STATUS / "status.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"state": "starting", "revision": None, "stats": {}, "logs": []}
    if time() - current.get("updated_at", 0) > 15:
        current["state"] = "offline"
    return current


@router.get("/managed-records/status")
def managed_records_status() -> dict:
    try:
        current = json.loads(MANAGED_STATUS.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {"state": "unavailable", "updated_at": None, "records": []}
    current["state"] = "stale" if time() - current.get("updated_at", 0) > 20 else "current"
    return current


def publish(path: Path, payload: BaseModel, *, durable: bool = False) -> None:
    STATE.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=STATE, mode="w", encoding="utf-8", delete=False) as file:
        pending = Path(file.name)
        try:
            file.write(payload.model_dump_json())
            if durable:
                file.flush()
                os.fsync(file.fileno())
            file.close()
            pending.chmod(0o644)
            pending.replace(path)
            if durable:
                descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
        finally:
            pending.unlink(missing_ok=True)


@router.get("/settings", response_model=Snapshot)
def settings() -> Snapshot:
    try:
        return Snapshot.model_validate_json(SNAPSHOT.read_bytes())
    except FileNotFoundError:
        return initial()
    except ValidationError:
        return applied_snapshot() or initial()


def applied_snapshot() -> Snapshot | None:
    try:
        return Snapshot.model_validate_json((STATUS / "applied.json").read_bytes())
    except (FileNotFoundError, ValidationError):
        return None


def matching_client_group(settings: Settings, address):
    matches = [(network.prefixlen, group) for group in settings.client_groups
               for value in group.networks if address in (network := ip_network(value))]
    return max(matches, key=lambda match: match[0])[1] if matches else None


def applied_settings() -> Settings:
    if applied := applied_snapshot():
        return applied.settings
    desired = settings()
    if read_status().get("revision") == desired.revision:
        return desired.settings
    return initial().settings


@router.put("/settings", response_model=Snapshot, status_code=202)
def update_settings(new: Settings, x_setup_token: str = Header(default=""),
                    dns_console_session: str = Cookie(default="")) -> Snapshot:
    """Stage validated settings. Check DNS runtime status for the applied revision."""
    require_setup_token(x_setup_token)
    return stage_settings(new, actor=session_actor(dns_console_session))


def session_actor(token: str) -> str:
    from . import users
    principal = users.principal_from_cookie(token) if isinstance(token, str) else None
    return principal["username"] if principal else "API"


def stage_settings(new: Settings, *, actor: str, source: str = "save",
                   restored_from: str | None = None, expected_revision: str | None = None,
                   reserved_revision: str | None = None) -> Snapshot:
    from . import dns_backups
    with settings_lock:
        previous = settings()
        if expected_revision is not None and previous.revision != expected_revision:
            raise HTTPException(status_code=409, detail="dns_revision_changed")
        new = new.model_copy(deep=True)
        _advance_serials(new, previous.settings)
        snapshot = Snapshot(revision=reserved_revision or uuid4().hex, settings=new)
        try:
            dns_backups.archive(previous, actor="Система", source="baseline")
            applied = applied_snapshot()
            if applied is not None:
                dns_backups.archive(applied, actor="Система", source="baseline")
            dns_backups.archive(snapshot, actor=actor, source=source, restored_from=restored_from)
            publish(SNAPSHOT, snapshot, durable=reserved_revision is not None)
        except OSError as failure:
            dns_backups.discard(snapshot.revision)
            raise HTTPException(status_code=503, detail="dns_history_write_failed") from failure
        dns_backups.prune()
        return snapshot


def _advance_serials(new: Settings, previous: Settings) -> None:
    if previous is not None:
        old_zones = {zone.name: zone for zone in previous.authoritative_zones}
        for zone in new.authoritative_zones:
            old = old_zones.get(zone.name)
            if old is None:
                continue
            changed = zone.model_copy(update={"serial": old.serial}) != old
            if changed and zone.serial <= old.serial:
                if old.serial == 4294967295:
                    raise HTTPException(status_code=409, detail="soa_serial_exhausted")
                zone.serial = old.serial + 1
            elif not changed and zone.serial < old.serial:
                zone.serial = old.serial


@router.post("/cache/flush", response_model=CacheFlushOperation, status_code=202)
def flush_cache(request: CacheFlushRequest, x_setup_token: str = Header(default="")) -> CacheFlushOperation:
    """Request eviction of the domain and its subdomains from the DNS caches."""
    require_setup_token(x_setup_token)
    with cache_lock:
        current = read_status()
        if current["state"] in {"starting", "offline"} or not current.get("revision"):
            raise HTTPException(status_code=503, detail="resolver_unavailable")
        try:
            pending = CacheFlushOperation.model_validate_json(CACHE_REQUEST.read_bytes())
        except FileNotFoundError:
            pending = None
        if pending and (current.get("cache_operation") or {}).get("id") != pending.id:
            raise HTTPException(status_code=409, detail="cache_flush_pending")
        operation = CacheFlushOperation(id=uuid4().hex, domain=request.domain)
        publish(CACHE_REQUEST, operation)
    return operation


@router.get("/status")
def status() -> dict:
    """Return applied DNS revision, cache counters and recent operational logs."""
    runtime = read_status()
    try:
        ingress = json.loads((STATUS / "client-transports.json").read_bytes())
        if time() - ingress["updated_at"] <= 10:
            runtime["client_transports"] = ingress
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return runtime

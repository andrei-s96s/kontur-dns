"""Refresh public HTTPS domain lists outside the resolver."""
from __future__ import annotations

import asyncio
from contextlib import contextmanager, nullcontext
import http.client
import json
import logging
import socket
import ssl
import time
from ipaddress import ip_address, ip_network
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit

from fastapi import APIRouter, Cookie, Header, HTTPException
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from . import dns_settings, storage

DOMAINS_FILE = dns_settings.STATE / "feed-domains.json"
STATE_FILE = storage.STATE / "feed-status.json"
GEO_FILE = dns_settings.STATE / "geo-prefixes.json"
GEO_STATE_FILE = storage.STATE / "geo-status.json"
MAX_BYTES = 10_000_000
GEO_MAX_BYTES = 8_000_000
MAX_DOMAINS = 250_000
# These assets travel as JSON strings in a single 48 MiB cluster response.
# Leave 16 MiB for DNS settings, directory data, and the envelope.
FEED_WIRE_BUDGET = 24 * 1024 * 1024
GEO_WIRE_BUDGET = 8 * 1024 * 1024
router = APIRouter(prefix="/api/v1/dns", tags=["Blocklists"])
refresh_lock = Lock()


class FeedDomains(BaseModel):
    sources: dict[str, list[str]]


class GeoPrefixes(BaseModel):
    countries: dict[str, dict[str, list[str]]]


def check_asset_budget(payload: BaseModel, budget: int, name: str) -> None:
    encoded = json.dumps(payload.model_dump_json(), ensure_ascii=False).encode()
    if len(encoded) > budget:
        raise ValueError(f"{name} snapshot exceeds {budget // (1024 * 1024)} MiB cluster budget")


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return {}


class PinnedConnection(http.client.HTTPSConnection):
    """Connect to the verified IP while checking TLS against the requested host."""

    def __init__(self, host: str, address: str):
        context = ssl.create_default_context()
        super().__init__(host, timeout=6, context=context)
        self.address = address
        self.tls_context = context

    def connect(self):
        connection = socket.create_connection((self.address, 443), timeout=self.timeout)
        try:
            self.sock = self.tls_context.wrap_socket(connection, server_hostname=self.host)
        except BaseException:
            connection.close()
            raise


def download(url: str, max_bytes: int = MAX_BYTES) -> bytes:
    target = urlsplit(url)
    host = target.hostname
    if host is None:
        raise ValueError("missing HTTPS host")
    records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(record[4][0] for record in records))
    def is_public(address: str) -> bool:
        ip = ip_address(address)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return ip.is_global and not ip.is_multicast and not ip.is_reserved

    if not addresses or not all(map(is_public, addresses)):
        raise ValueError("host must resolve exclusively to public IPs")
    addresses.sort(key=lambda address: ip_address(address).version)
    target_path = target.path or "/"
    if target.query:
        target_path += "?" + target.query
    connection = PinnedConnection(host, addresses[0])
    try:
        connection.request("GET", target_path, headers={"Accept": "text/plain", "Accept-Encoding": "identity"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"HTTP {response.status}; redirects are not followed")
        deadline = time.monotonic() + 18
        content = bytearray()
        while len(content) <= max_bytes:
            if time.monotonic() >= deadline:
                raise ValueError("download time limit exceeded")
            chunk = response.read1(min(65536, max_bytes + 1 - len(content)))
            if not chunk:
                return bytes(content)
            content.extend(chunk)
        raise ValueError(f"list exceeds {max_bytes // 1_000_000} MB")
    finally:
        connection.close()


def parse(content: bytes) -> list[str]:
    domains = set()
    for line in content.decode("utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")):
            continue
        values = line.split()
        if len(values) > 1:
            try:
                ip_address(values[0])
            except ValueError:
                # A domain followed by whitespace is an ABP rule or metadata,
                # not a hosts-file entry. Never truncate cosmetic rules at '#'.
                continue
            else:
                values = values[1:]
        for value in values:
            if value.startswith("||") and not value.startswith("||~"):
                # DNS cannot represent ABP options (for example third-party),
                # URL paths, cosmetic rules, exceptions, or wildcards.
                if "$" in value:
                    continue
                value = value[2:]
                if value.endswith("^"):
                    value = value[:-1]
                if any(char in value for char in "/*^|?!#"):
                    continue
            elif value.startswith(("!", "[", "@@", "|", "*", ".")) or "#" in value:
                continue
            if "." not in value or value.lower().rstrip(".").endswith(".localhost"):
                continue
            try:
                ip_address(value.rstrip("."))
            except ValueError:
                pass
            else:
                continue
            try:
                domain = dns_settings.normalize_zone(value)
            except ValueError:
                continue
            domains.add(domain)
            if len(domains) > MAX_DOMAINS:
                raise ValueError(f"list exceeds {MAX_DOMAINS} unique domains")
    if not domains:
        raise ValueError("no valid domains in the list")
    return sorted(domains)


def parse_prefixes(content: bytes, version: int) -> list[str]:
    prefixes = set()
    for line in content.decode("utf-8-sig").splitlines():
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        network = ip_network(value, strict=False)
        if network.version != version:
            raise ValueError(f"unexpected IPv{network.version} prefix in IPv{version} list")
        if network.network_address.is_global and not network.network_address.is_multicast:
            prefixes.add(str(network))
        if len(prefixes) > 100_000:
            raise ValueError("country list exceeds 100000 prefixes")
    return sorted(prefixes)


def refresh_geo(now: float) -> None:
    settings = dns_settings.settings().settings.geo_blocking
    previous_prefixes = read_json(GEO_FILE).get("countries", {})
    previous_status = read_json(GEO_STATE_FILE)
    prefixes = {code: previous_prefixes[code] for code in settings.countries if code in previous_prefixes}
    status = {code: row for code, row in previous_status.items() if code in settings.countries}
    if not settings.enabled:
        prefixes = {}
        status = {}
    for code in settings.countries if settings.enabled else []:
        old = status.get(code, {})
        if now - old.get("attempted_at", 0) < (86400 if not old.get("error") else 600):
            continue
        try:
            ipv4 = parse_prefixes(download(
                f"https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/{code.lower()}/{code.lower()}-ipv4.txt",
                GEO_MAX_BYTES,
            ), 4)
            ipv6 = parse_prefixes(download(
                f"https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/{code.lower()}/{code.lower()}-ipv6.txt",
                GEO_MAX_BYTES,
            ), 6)
            if not ipv4 and not ipv6:
                raise ValueError("country lists contain no public IP prefixes")
            candidate = GeoPrefixes(countries={**prefixes, code: {"ipv4": ipv4, "ipv6": ipv6}})
            check_asset_budget(candidate, GEO_WIRE_BUDGET, "geolocation")
        except (OSError, ValueError, http.client.HTTPException) as error:
            status[code] = {**old, "attempted_at": now, "error": str(error)[:180]}
        else:
            prefixes[code] = {"ipv4": ipv4, "ipv6": ipv6}
            status[code] = {
                "attempted_at": now,
                "updated_at": now,
                "ipv4_count": len(ipv4),
                "ipv6_count": len(ipv6),
                "error": None,
            }
    current = read_json(GEO_FILE).get("countries", {})
    if prefixes != current:
        dns_settings.publish(GEO_FILE, GeoPrefixes(countries=prefixes))
    if status != previous_status:
        storage.write_private(GEO_STATE_FILE, json.dumps(status, ensure_ascii=False))


def refresh(force_urls: set[str] | None = None, update_geo: bool = True, publish_guard=None) -> None:
    with refresh_lock:
        _refresh(force_urls, update_geo, publish_guard)


def _refresh(force_urls: set[str] | None = None, update_geo: bool = True, publish_guard=None) -> None:
    force_urls = force_urls or set()
    settings = dns_settings.settings().settings
    subscriptions = [group.subscription for group in settings.categories if group.subscription]
    active = {}
    for feed in [*settings.feeds, *subscriptions]:
        if feed.enabled and (feed.url not in active or feed.refresh_hours < active[feed.url].refresh_hours):
            active[feed.url] = feed
    old = read_json(DOMAINS_FILE).get("sources", {})
    status = {url: row for url, row in read_json(STATE_FILE).items() if url in active}
    sources = {url: domains for url, domains in old.items() if url in active}
    for url, feed in active.items():
        now = time.time()
        previous = status.get(url, {})
        interval = 600 if previous.get("error") else feed.refresh_hours * 3600
        if url not in force_urls and now - previous.get("attempted_at", 0) < interval:
            continue
        try:
            domains = parse(download(url))
            candidate = FeedDomains(sources={**sources, url: domains})
            check_asset_budget(candidate, FEED_WIRE_BUDGET, "external lists")
        except (OSError, ValueError, http.client.HTTPException) as error:
            status[url] = {**previous, "attempted_at": now, "error": str(error)[:180]}
        else:
            sources[url] = domains
            status[url] = {"attempted_at": now, "updated_at": now, "count": len(domains), "error": None}
    with publish_guard() if publish_guard else nullcontext():
        if sources != old:
            dns_settings.publish(DOMAINS_FILE, FeedDomains(sources=sources))
        if status != read_json(STATE_FILE):
            storage.write_private(STATE_FILE, json.dumps(status, ensure_ascii=False))
    if update_geo:
        refresh_geo(time.time())


def refresh_registered() -> bool:
    from . import full_backup
    if not full_backup.begin_mutation():
        return False
    try:
        refresh()
        return True
    finally:
        full_backup.end_mutation()


async def run() -> None:
    from . import cluster
    while True:
        if cluster.replica():
            await asyncio.sleep(10)
            continue
        try:
            await run_in_threadpool(refresh_registered)
        except Exception as error:
            if not isinstance(error, HTTPException) or error.status_code != 503:
                logging.getLogger(__name__).exception("Blocklist refresh failed")
        await asyncio.sleep(20)


class RefreshRequest(BaseModel):
    url: str


@router.post("/feed-refresh")
async def refresh_feed(request: RefreshRequest, x_setup_token: str = Header(default=""),
                       dns_console_session: str = Cookie(default="")) -> dict:
    from . import access_control, users
    dns_settings.require_setup_token(x_setup_token)
    @contextmanager
    def permitted_publish():
        with users.security_transaction():
            access_control.require_permission(users.require_current_session(dns_console_session), "feeds_update")
            yield
    with permitted_publish():
        pass
    settings = dns_settings.settings().settings
    sources = [feed for feed in settings.feeds]
    sources.extend(group.subscription for group in settings.categories if group.subscription)
    if not any(source.enabled and source.url == request.url for source in sources):
        raise HTTPException(status_code=404, detail="enabled_feed_not_found")
    try:
        await run_in_threadpool(refresh, {request.url}, False, permitted_publish)
    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(status_code=503, detail="feed_refresh_failed") from error
    return read_json(STATE_FILE).get(request.url, {})


@router.get("/feed-status")
def feed_status(x_setup_token: str = Header(default="")) -> dict:
    dns_settings.require_setup_token(x_setup_token)
    return read_json(STATE_FILE)


@router.get("/geo-status")
def geo_status(x_setup_token: str = Header(default="")) -> dict:
    dns_settings.require_setup_token(x_setup_token)
    return read_json(GEO_STATE_FILE)

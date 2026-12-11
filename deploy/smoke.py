#!/usr/bin/env python3
"""Check a running local Compose deployment without modifying it."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


def http(
    url: str, data: dict | None = None, expected: int = 200, host: str | None = None,
    session: str = "",
) -> bytes:
    headers = {"Content-Type": "application/json"}
    request = Request(
        url,
        data=None if data is None else json.dumps(data).encode(),
        headers=headers,
    )
    if host:
        request.add_unredirected_header("Host", host)
    if session:
        request.add_unredirected_header("Cookie", f"dns_console_session={session}")
    try:
        with urlopen(request, timeout=4) as response:
            status, body = response.status, response.read()
    except HTTPError as error:
        status, body = error.code, error.read()
    assert status == expected, f"{url}: HTTP {status}, expected {expected}"
    return body


def dns(host: str, port: int, domain: str, tcp: bool = False) -> str:
    return subprocess.run(
        [
            "dig", f"@{host}", "-p", str(port), "+time=2", "+tries=1",
            "+tcp" if tcp else "+notcp", "+noall", "+comments", "+answer", domain, "A",
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=6,
    ).stdout


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--web", default="http://127.0.0.1:18741")
    parser.add_argument("--dns-host", default="127.0.0.1")
    parser.add_argument("--dns-port", type=int, default=5354)
    parser.add_argument("--analytics", action="store_true", help="require configured ClickHouse")
    args = parser.parse_args()
    web = args.web.rstrip("/")
    session = os.environ.get("DNS_SMOKE_SESSION", "")
    endpoint = urlsplit(web)
    if session and endpoint.scheme != "https" and endpoint.hostname not in {"127.0.0.1", "::1", "localhost"}:
        parser.error("Use HTTPS to send DNS_SMOKE_SESSION to a remote web endpoint.")

    def api(path: str, data: dict | None = None, expected: int = 200) -> bytes:
        try:
            return http(web + path, data, expected, session=session)
        except AssertionError as error:
            if not session and "HTTP 401" in str(error):
                raise SystemExit("Protected smoke checks need an operator session in DNS_SMOKE_SESSION.") from None
            raise

    for attempt in range(10):
        try:
            assert json.loads(http(web + "/healthz"))["status"] == "ok"
            break
        except (URLError, ConnectionResetError, TimeoutError, AssertionError):
            if attempt == 9:
                raise
            time.sleep(1)
    html = http(web).decode()
    asset = re.search(r'<script[^>]+src="(/assets/[^"]+\.js)"', html)
    assert asset, "The web index does not reference a built JS asset"
    assert http(web + asset[1])
    assert http(web + "/blocked") == html.encode()
    assert http(web, host="blocked.lab.test") == html.encode()
    assert b"Swagger UI" in http(web + "/docs")
    schema = json.loads(http(web + "/openapi.json"))
    assert "/api/v1/settings/clickhouse" in schema["paths"]
    assert "/api/v1/dns/cache/flush" in schema["paths"]
    settings = json.loads(api("/api/v1/dns/settings"))
    assert "upstreams" in settings["settings"]
    for _ in range(6):
        status = json.loads(api("/api/v1/dns/status"))
        if status["state"] == "running":
            break
        time.sleep(1)
    assert status["state"] == "running", status.get("error")
    print("OK web, block page, API and OpenAPI")

    lookup = "/api/v1/policy/lookup"
    for domain, action in (("ads.example.org", "block"), ("service.lab.test", "allow")):
        body = {"domain": domain, "client_ip": "192.0.2.1"}
        assert json.loads(api(lookup, body))["action"] == action
    print("OK policy lookup")

    for tcp in (False, True):
        resolved = dns(args.dns_host, args.dns_port, "service.lab.test", tcp)
        answers = set(re.findall(r"\sIN\s+A\s+(\S+)", resolved))
        assert "status: NOERROR" in resolved and answers == {"192.0.2.10", "192.0.2.11"}, resolved
        blocked = dns(args.dns_host, args.dns_port, "www.ads.example.org", tcp)
        assert "status: NXDOMAIN" in blocked, blocked
        redirected = dns(args.dns_host, args.dns_port, "blocked.lab.test", tcp)
        redirect_ips = set(re.findall(r"\sIN\s+A\s+(\S+)", redirected))
        assert "status: NOERROR" in redirected and redirect_ips == {"127.0.0.1"}, redirected
        protocol = "TCP" if tcp else "UDP"
        print(f"OK DNS {protocol}, two A records, suffix blocking and block-page A record")

    health = json.loads(api("/api/v1/analytics/health"))["status"]
    traffic = "/api/v1/analytics/traffic?hours=24"
    if args.analytics or health == "ok":
        assert health == "ok", f"ClickHouse status: {health}"
        connection = json.loads(api("/api/v1/settings/clickhouse"))
        assert connection["database"] and "password" not in connection
        assert len(json.loads(api(traffic))["buckets"]) == 24
        print("OK ClickHouse and traffic report")
    else:
        api(traffic, expected=503)
        print(f"OK analytics unavailable state ({health})")


if __name__ == "__main__":
    main()

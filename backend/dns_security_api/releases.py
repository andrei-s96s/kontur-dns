"""Small, node-local cache of public release metadata. Never downloads executables."""
import json
import os
import re
from threading import Lock
from time import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from http.client import HTTPException

from . import storage

VERSION = r"v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}"
URL = "https://api.github.com/repos/andrei-s96s/kontur-dns/releases?per_page=30"
LOCK = Lock()


def number(tag):
    return tuple(map(int, tag[1:].split("."))) if re.fullmatch(VERSION, tag) else ()


def catalog(rows):
    if not isinstance(rows, list):
        raise ValueError("invalid response")
    releases = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("draft") is not False or row.get("prerelease") is not False:
            continue
        tag = row.get("tag_name")
        if not isinstance(tag, str) or not number(tag):
            continue
        assets = {item.get("name") for item in row.get("assets") or [] if isinstance(item, dict) and item.get("state") == "uploaded"}
        required = {"SHA256SUMS", f"kontur-dns-{tag}-linux-amd64.tar.gz",
                    f"kontur-dns-{tag}-images-linux-amd64.tar.gz"}
        if required <= assets:
            releases[tag] = {"tag": tag, "notes": str(row.get("body") or "")[:4000]}
    if not releases:
        raise ValueError("no complete stable releases")
    return [releases[key] for key in sorted(releases, key=number, reverse=True)[:5]]


def cached():
    try:
        return json.loads((storage.STATE / "releases.json").read_bytes())
    except FileNotFoundError:
        return {}


def summary():
    data = cached()
    installed = os.getenv("DNS_SECURITY_BUILD", "")
    latest = (data.get("releases") or [{}])[0].get("tag", "")
    available = (number(installed) and number(latest) > number(installed)
                 and not data.get("check_error") and 0 <= time() - data.get("checked", 0) < 90000)
    return {**data, "recursor": os.getenv("KONTUR_RECURSOR_BUILD"),
            "clickhouse": os.getenv("KONTUR_CLICKHOUSE_BUILD"), "installed": installed, "available": latest if available else None}


def check(manual=False):
    with LOCK:
        data = cached()
        interval = 15 if manual else 3600 if data.get("check_error") else 86400
        if 0 <= time() - data.get("attempt", 0) < interval:
            return
        now = int(time())
        try:
            with urlopen(Request(URL, headers={"User-Agent": "Kontur-DNS", "Accept": "application/vnd.github+json"}),
                         timeout=10) as response:
                rows = json.loads(response.read(2_000_000))
            data = {"releases": catalog(rows), "checked": now}
        except HTTPError as exc:
            data["check_error"] = "limit" if exc.code in (403, 429) else "network"
        except (URLError, OSError, HTTPException):
            data["check_error"] = "network"
        except (ValueError, TypeError):
            data["check_error"] = "invalid"
        data["attempt"] = now
        storage.write_private(storage.STATE / "releases.json", json.dumps(data, ensure_ascii=False))

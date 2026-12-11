#!/usr/bin/env python3
"""Read-only DNS and host checks before moving Контур DNS to another server."""
from __future__ import annotations

import argparse
from datetime import UTC, datetime
import ipaddress
import json
from pathlib import Path
import shutil
import subprocess
import sys

from dns_probe import query


def command(args):
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=5)
        return {"ok": result.returncode == 0, "output": result.stdout.strip()[:1500],
                "error": result.stderr.strip()[:300] if result.returncode else None}
    except (OSError, subprocess.TimeoutExpired) as failure:
        return {"ok": False, "error": str(failure)}


def route(address):
    result = command(["ip", "-j", "route", "get", address])
    if result["ok"]:
        try:
            rows = json.loads(result["output"])
            return [{key: row[key] for key in ("dev", "gateway", "prefsrc") if key in row} for row in rows]
        except (ValueError, TypeError):
            pass
    return {"error": result.get("error") or "route information unavailable"}


def run(args):
    checks = []
    def record(name, ok, details, *, warning=False):
        checks.append({"check": name, "status": "ok" if ok else "warning" if warning else "failed", "details": details})
    for tcp in (False, True):
        try:
            response = query(args.resolver, args.port, args.query, tcp=tcp)
            usable = response["rcode"] == 0 and any(row["type"] == 1 and row["section"] == "answer" for row in response["records"])
            record("resolver_" + ("tcp" if tcp else "udp"), usable, response)
        except (OSError, ValueError) as failure:
            record("resolver_" + ("tcp" if tcp else "udp"), False, str(failure))
    if args.authoritative:
        try:
            nameservers = query(args.bootstrap, 53, args.zone, 2)
            targets = list(dict.fromkeys(record["data"] for record in nameservers["records"] if record["type"] == 2))[:2]
            if not targets:
                raise ValueError("bootstrap did not provide zone nameservers")
            for target in targets:
                addresses = query(args.bootstrap, 53, target, 1)
                address = next(record["data"] for record in addresses["records"] if record["type"] == 1)
                outcomes = {}
                for tcp in (False, True):
                    try:
                        result = query(address, 53, args.zone, 6, tcp=tcp, recursive=False)
                        outcomes["tcp" if tcp else "udp"] = result
                    except (OSError, ValueError) as failure:
                        outcomes["tcp" if tcp else "udp"] = {"error": str(failure)}
                good = all(result.get("rcode") == 0 and result.get("aa") and any(
                    row["type"] == 6 and row["section"] == "answer" for row in result.get("records", [])
                ) for result in outcomes.values())
                record("authoritative_" + target, good, {"server": address, "route": route(address), "responses": outcomes})
        except (OSError, ValueError, StopIteration) as failure:
            record("authoritative_discovery", False, str(failure))
    if args.host:
        record("docker_compose", (result := command(["docker", "compose", "version", "--short"]))["ok"], result)
        clock = command(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
        record("clock_sync", clock["ok"] and clock["output"] == "yes", clock, warning=True)
        disk = shutil.disk_usage(args.data_dir)
        record("disk_space", True, {"free_bytes": disk.free, "total_bytes": disk.total, "path": str(Path(args.data_dir).resolve())})
        listeners = command(["ss", "-H", "-lntu", "sport", "=", ":53"])
        record("existing_dns_listeners", True, listeners)
    return {"time": datetime.now(UTC).isoformat(), "resolver": args.resolver, "checks": checks,
            "ready": not any(check["status"] == "failed" for check in checks),
            "scope": "Read-only connectivity and host checks; no configuration or routes changed."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resolver", default="127.0.0.1", type=lambda value: str(ipaddress.ip_address(value)))
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--query", default="example.org")
    parser.add_argument("--authoritative", action="store_true", help="also query current authoritative nameservers directly over UDP/TCP")
    parser.add_argument("--bootstrap", default="1.1.1.1", type=lambda value: str(ipaddress.ip_address(value)))
    parser.add_argument("--zone", default="workos.com")
    parser.add_argument("--host", action="store_true", help="include Docker, clock, disk and existing port-53 listeners")
    parser.add_argument("--data-dir", default=".")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    report = run(args)
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["ready"] else 1


if __name__ == "__main__":
    sys.exit(main())

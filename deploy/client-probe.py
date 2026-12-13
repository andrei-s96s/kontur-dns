#!/usr/bin/env python3
"""Check client-visible DNS over UDP and TCP without the web panel."""

import argparse
from datetime import UTC, datetime
from ipaddress import IPv4Address, ip_address
import json
import math
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
from time import sleep

from dns_probe import name_wire, query


def dns_name(value):
    name = value.rstrip(".").encode("idna").decode("ascii").lower()
    name_wire(name)
    if not name:
        raise ValueError("expected a DNS name")
    return name + "."


def address_answers(response, name):
    reachable = {name}
    records = [row for row in response["records"] if row["section"] == "answer"]
    while True:
        targets = {row["data"].lower() for row in records
                   if row["type"] == 5 and row["name"].lower() in reachable}
        if targets <= reachable:
            break
        reachable.update(targets)
    addresses = sorted({row["data"] for row in records if row["type"] == 1 and row["name"].lower() in reachable})
    return addresses, reachable


def check(resolver, port, name, transport, timeout, expected=None, target=None):
    result = {"name": name, "transport": transport, "ok": False}
    try:
        response = query(resolver, port, name, tcp=transport == "tcp", timeout=timeout, tcp_fallback=False)
    except (OSError, ValueError) as error:
        return {**result, "error": str(error)}
    addresses, reachable = address_answers(response, name)
    expected_addresses = address_answers(response, target)[0] if target else addresses
    result.update(rcode=response["rcode"], latency_ms=response["latency_ms"], addresses=addresses)
    if response["truncated"]:
        result["error"] = "truncated_response"
    elif response["rcode"] != 0:
        result["error"] = "dns_error"
    elif target and target not in reachable - {name}:
        result["error"] = "unexpected_cname"
    elif not expected_addresses or (expected and expected not in expected_addresses):
        result["error"] = "unexpected_address"
    else:
        result["ok"] = True
    return result


def probe(args):
    cases = (
        ("external", args.external, None, None),
        ("internal", args.internal, str(args.internal_address), None),
        ("short", args.short, str(args.short_address), args.short_target),
    )
    checks = [{"case": case, **check(str(args.resolver), args.port, name, transport, args.timeout, address, target)}
              for case, name, address, target in cases for transport in ("udp", "tcp")]
    return {"time": datetime.now(UTC).isoformat(), "resolver": str(args.resolver),
            "port": args.port, "ok": all(row["ok"] for row in checks), "checks": checks}


def transition(report, state_file):
    """Persist failing checks and emit changes, including partial recovery."""
    target = [report["resolver"], report["port"], sorted(row["name"] for row in report["checks"])]
    try:
        previous = json.loads(state_file.read_text())
    except FileNotFoundError:
        previous = {}
    failed = {f'{row["case"]}/{row["transport"]}': row for row in report["checks"] if not row["ok"]}
    old = set(previous["failed"]) if previous.get("target") == target else set()
    state = {"target": target, "failed": sorted(failed), "checked_at": report["time"]}
    with NamedTemporaryFile(mode="w", dir=state_file.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            json.dump(state, handle)
            handle.flush()
            temporary.replace(state_file)
        finally:
            temporary.unlink(missing_ok=True)
    newly_failed = sorted(failed.keys() - old)
    recovered = sorted(old - failed.keys())
    baseline = previous.get("target") != target
    if newly_failed or recovered or baseline:
        event = "failure" if newly_failed else "partial_recovery" if failed else "baseline" if baseline else "recovery"
        print(json.dumps({
            "event": event, "time": report["time"], "resolver": report["resolver"], "port": report["port"],
            "new_failures": [failed[key] for key in newly_failed],
            "recovered": recovered, "remaining_failures": sorted(failed),
        }), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resolver", type=ip_address, required=True)
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--timeout", type=float, default=3)
    parser.add_argument("--external", type=dns_name, required=True)
    parser.add_argument("--internal", type=dns_name, required=True)
    parser.add_argument("--internal-address", type=IPv4Address, required=True)
    parser.add_argument("--short", type=dns_name, required=True)
    parser.add_argument("--short-address", type=IPv4Address, required=True)
    parser.add_argument("--short-target", type=dns_name, help="expected name in the short hostname's CNAME chain")
    parser.add_argument("--interval", type=int, help="repeat this check after the specified seconds")
    parser.add_argument("--state-file", type=Path, help="keep failure state and emit JSON alerts on transitions")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not math.isfinite(args.timeout) or not 0 < args.timeout <= 30:
        parser.error("expected a port between 1 and 65535 and timeout between 0 and 30 seconds")
    if args.short.count(".") != 1:
        parser.error("--short must be a single hostname without a domain suffix")
    if args.interval is not None and (args.interval < 1 or args.state_file is None):
        parser.error("--interval requires a positive number of seconds and --state-file")
    if args.state_file:
        args.state_file.parent.mkdir(parents=True, exist_ok=True)
    while True:
        report = probe(args)
        if args.state_file:
            transition(report, args.state_file)
        else:
            print(json.dumps(report, indent=2))
        if args.interval is None:
            return 0 if report["ok"] else 1
        sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())

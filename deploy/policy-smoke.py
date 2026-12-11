#!/usr/bin/env python3
"""Small real-Recursor policy checks, only in an isolated --network none container.

The upstream and country prefixes below are synthetic documentation fixtures.
No production volume, public resolver, route or host audit setting is used.
"""
import importlib.util
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import sys
from tempfile import TemporaryDirectory
import threading

sys.path.insert(0, "/etc/dns-security")
from dns_probe import name_wire, parse, query, read_name

spec = importlib.util.spec_from_file_location("policy_runner", "/etc/dns-security/run-recursor.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
os.environ.pop("DNS_SECURITY_DNS_LAN_IP", None)
os.environ.pop("DNS_SECURITY_DNS_LAN_NETWORK", None)


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        payload, connection = self.request
        offset = 12
        while payload[offset]:
            offset += payload[offset] + 1
        end = offset + 5
        kind = struct.unpack("!H", payload[offset + 1:offset + 3])[0]
        value = socket.inet_aton("192.0.2.25") if kind == 1 else socket.inet_pton(socket.AF_INET6, "2001:db8::25") if kind == 28 else b""
        answer = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(value)) + value if value else b""
        ident, flags = struct.unpack("!HH", payload[:4])
        name, _ = read_name(payload, 12)
        count = int(bool(answer))
        if name in {'alias.example.', 'allowed-alias.example.'} and kind == 1:
            target = name_wire('blocked.example.')
            answer = (b'\xc0\x0c' + struct.pack('!HHIH', 5, 1, 60, len(target)) + target
                      + target + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton('192.0.2.25'))
            count = 2
        connection.sendto(struct.pack("!6H", ident, 0x8080 | (flags & 0x100), 1, count, 0, 0) + payload[12:end] + answer, self.client_address)


class Server(socketserver.ThreadingUDPServer):
    daemon_threads = True


def ask(name, kind=1, source=None):
    if source is None:
        result = query("127.0.0.1", 5354, name, kind, timeout=4)
    else:
        payload = struct.pack("!6H", 42, 0x100, 1, 0, 0, 0) + name_wire(name) + struct.pack("!HH", kind, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
            connection.settimeout(4)
            connection.bind((source, 0))
            connection.connect(("127.0.0.1", 5354))
            connection.send(payload)
            result = parse(connection.recv(65535), 42, name, kind)
    return result["rcode"], result["answers"]


def hits():
    stats = dict(line.split() for line in runner.command([*runner.CONTROL, "get-all"]).splitlines() if len(line.split()) == 2)
    return int(stats["packetcache-hits"])


def main():
    server = Server(("127.0.0.3", 0), Upstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    process = helper = directory = None
    temporary = TemporaryDirectory(prefix="policy-fixtures-")
    runner.GEO_PREFIXES = Path(temporary.name) / "geo-prefixes.json"
    runner.FEEDS = Path(temporary.name) / "feeds.json"
    runner.GEO_PREFIXES.write_text(json.dumps({"countries": {"US": {"ipv4": ["192.0.2.0/24"], "ipv6": ["2001:db8::/32"]}}}))
    endpoint = {"address": "127.0.0.3", "port": server.server_address[1]}
    settings = {"upstreams": [endpoint], "upstream_mode": "balanced",
        "forwarding": [{"zone": "example", "servers": [endpoint], "recursive": True, "unsigned_zone": True}],
        "blacklist": ["blocked.example"], "allowlist": [], "feeds": [], "categories": [], "rules": [], "local_records": [],
        "cache": {"packet_enabled": True, "packet_entries": 10000, "record_entries": 10000, "packet_exclusions": ["uncached.example"]},
        "log_queries": False, "geo_blocking": {"enabled": True, "countries": ["US"]},
        "dga": {"enabled": True, "review_threshold": .84, "block_threshold": .90}, "blocking_response": "refused"}
    def apply(revision):
        nonlocal process, helper, directory
        previous = directory
        directory, _, process, helper = runner.activate({"revision": revision, "settings": settings}, process)
        assert helper is None
        if previous:
            previous.cleanup()
    try:
        settings["blocking_enabled"] = False
        apply("policy-global-off")
        for name in ("geo.example.", "blocked.example.", "xj9q7v2k8z4m6p1r5s3t.example."):
            assert ask(name) == (0, 1), name
        print("PASS global disable bypasses Geo, blocklist and DGA", flush=True)

        settings.update(blocking_enabled=True, allowlist=["safe.example"], dga={"enabled": False})
        apply("policy-geo-refused")
        assert ask("geo.example.") == (5, 0)
        assert ask("geo.example.", 28) == (5, 0)
        assert ask("safe.example.") == (0, 1)
        print("PASS actual IPv4/IPv6 Geo uses REFUSED and honors allowlist", flush=True)

        settings.update(geo_blocking={"enabled": False, "countries": []},
            dga={"enabled": True, "review_threshold": .84, "block_threshold": .90},
            rules=[{"name": "client block", "enabled": True, "target_type": "domain", "target": "scoped.example", "source_networks": ["127.0.0.2/32"], "qtype": "", "action": "block"}],
            authoritative_zones=[{"name": "corp.example", "ttl": 300, "serial": 1, "records": [{"owner": "www", "kind": "A", "content": "192.0.2.70", "ttl": 60}]},
                                 {"name": "2.0.192.in-addr.arpa", "ttl": 300, "serial": 1, "records": [{"owner": "25", "kind": "PTR", "content": "printer.corp.example", "ttl": 60}]}])
        apply("policy-rules-dga-zones")
        assert ask("vzpfmchgclgmmoyq2n7.example.") == (0, 1)
        assert ask("xj9q7v2k8z4m6p1r5s3t.example.") == (5, 0)
        print("PASS actual DGA review allows response and high score blocks", flush=True)
        assert ask("scoped.example.", source="127.0.0.1") == (0, 1)
        assert ask("scoped.example.", source="127.0.0.2") == (5, 0)
        assert ask("scoped.example.", source="127.0.0.1") == (0, 1)
        print("PASS packet cache does not bypass client-scoped block", flush=True)
        assert ask("www.corp.example.") == (0, 1)
        assert ask("corp.example.", 6) == (0, 1)
        assert ask("25.2.0.192.in-addr.arpa.", 12) == (0, 1)
        print("PASS actual authoritative A, SOA and reverse PTR", flush=True)
        assert ask("cache.example.") == (0, 1)
        before = hits()
        assert ask("cache.example.") == (0, 1)
        assert hits() > before
        before = hits()
        assert ask("uncached.example.") == (0, 1)
        assert ask("uncached.example.") == (0, 1)
        assert hits() == before
        print("PASS real packet-cache hit and configured exclusion", flush=True)

        settings["cache"]["packet_enabled"] = False
        settings['dga'] = {'enabled': False}
        settings['allowlist'] = ['safe.example', 'allowed-alias.example']
        apply("policy-packet-cache-off")
        assert ask('alias.example.') == (5, 0)
        assert ask('allowed-alias.example.') == (0, 2)
        print('PASS CNAME target cannot bypass domain block; explicit original allow overrides it', flush=True)
        before = hits()
        assert ask("cache-disabled.example.") == (0, 1)
        assert ask("cache-disabled.example.") == (0, 1)
        assert hits() == before
        print("PASS disabled packet cache remains disabled", flush=True)

        managed = {"name": "managed.example", "ttl": 30, "serial": 2, "records": [
            {"owner":"app","kind":"A","content":"192.0.2.10","ttl":30,"health_check_port":443},
            {"owner":"app","kind":"A","content":"192.0.2.11","ttl":30,"health_check_port":443}]}
        settings["authoritative_zones"].append(managed)
        apply("policy-managed-zone")
        assert ask("app.managed.example.") == (0, 2)
        first = (managed["name"], "app", "A", "192.0.2.10", 443)
        second = (managed["name"], "app", "A", "192.0.2.11", 443)
        assert runner.reload_managed_zones(directory.name, settings, {first:False, second:True})
        assert ask("app.managed.example.") == (0, 1)
        assert runner.reload_managed_zones(directory.name, settings, {first:False, second:False})
        assert ask("app.managed.example.") == (0, 2)
        print("PASS managed authoritative RRset reloads healthy address and fails open when all down", flush=True)
    finally:
        runner.terminate(process)
        runner.terminate(helper)
        if directory:
            directory.cleanup()
        temporary.cleanup()
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()

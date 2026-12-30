"""Run Recursor from a validated local revision and publish runtime status."""
import json
import os
import re
import select
import signal
import subprocess
import sys
from collections import defaultdict, deque
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, time
from uuid import uuid4

from query_journal import QueryJournal
from managed_health import ManagedHealth, active_records

BASE = Path("/etc/dns-security")
CONFIG = Path("/var/lib/dns-config/settings.json")
FEEDS = CONFIG.with_name("feed-domains.json")
GEO_PREFIXES = CONFIG.with_name("geo-prefixes.json")
FLUSH = CONFIG.with_name("cache-flush.json")
PROBE = CONFIG.with_name("dns-probe.json")
STATUS = Path("/var/lib/dns-status/status.json")
HEALTH_STATUS = STATUS.with_name("managed-records.json")
QUERIES = STATUS.with_name("queries.json")
SPOOL = STATUS.with_name("analytics-spool")
SPOOL_BATCH_LIMIT = 64
MAX_SPOOL_BATCH_LIMIT = 1024
SPOOL_BATCH_SIZE = 256
LAST_GOOD = STATUS.with_name("applied.json")
CONTROL = ["rec_control", "--socket-dir=/tmp"]
INITIAL = {"revision": "initial", "settings": None}
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
CONFIG_ERRORS = (RuntimeError, OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired)
STATS = {
    "questions", "packetcache-hits", "packetcache-misses", "packetcache-entries",
    "cache-entries", "cache-hits", "cache-misses", "negative-cache-entries", "servfail-answers",
}
stop = Event()
logs = deque(maxlen=100)


def command(args, *, timeout=5):
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout).strip()[-800:])
    return result.stdout.strip()


def collect_output(process):
    for line in process.stdout:
        line = line.rstrip()
        if 'subsystem="control"' in line and ('command="ping"' in line or 'command="get-all"' in line):
            continue
        logs.append(line[-1200:])
        print(line, flush=True)


def lua_table(name, entries):
    lines = [f"local {name} = {{}}"]
    for offset in range(0, len(entries), 512):
        lines.append("do local function populate()")
        lines.extend(f"{name}[{json.dumps(key)}] = {value}" for key, value in entries[offset:offset + 512])
        lines.append("end populate() end")
    return "\n".join(lines) + "\n"


def lua_shared_rows(name, entries):
    shared = {}
    references = []
    storage = f"{name}_rows"
    for key, value in entries:
        if value == "true":
            references.append((key, value))
            continue
        index = shared.setdefault(value, len(shared) + 1)
        references.append((key, f"{storage}[{index}]"))
    return lua_table(storage, [(index, value) for value, index in shared.items()]) + lua_table(name, references)


def bind_txt(value):
    parts = []
    current = ""
    for character in value:
        if current and len((current + character).encode("utf-8")) > 200:
            parts.append(current)
            current = ""
        current += character
    if current:
        parts.append(current)
    return " ".join('"' + part.replace("\\", "\\\\").replace('"', '\\"') + '"' for part in parts)


def write_authoritative_zone(directory, zone, server_address, health=None):
    if health is not None:
        zone = {**zone, "records": active_records(zone, health)}
    name = zone["name"]
    origin = name + "."
    nameserver = (zone.get("nameserver") or "ns1." + name) + "."
    responsible = (zone.get("responsible") or "hostmaster." + name) + "."
    serial = zone.get("serial") or int(time())
    lines = [
        f"$ORIGIN {origin}", f"$TTL {zone['ttl']}",
        (f"@ IN SOA {nameserver} {responsible} ( {serial} {zone.get('refresh', 604800)} "
         f"{zone.get('retry', 86400)} {zone.get('expire', 2419200)} {zone.get('minimum_ttl', 604800)} )"),
    ]
    if not any(record["owner"] == "@" and record["kind"] == "NS" for record in zone["records"]):
        lines.append(f"@ IN NS {nameserver}")
    nameserver_owner = nameserver[:-1]
    if nameserver_owner.endswith("." + name):
        nameserver_owner = nameserver_owner[:-(len(name) + 1)] or "@"
    else:
        nameserver_owner = None
    has_ns_a = nameserver_owner is not None and any(
        record["owner"] == nameserver_owner and record["kind"] == "A" for record in zone["records"]
    )
    has_ns_aaaa = nameserver_owner is not None and any(
        record["owner"] == nameserver_owner and record["kind"] == "AAAA" for record in zone["records"]
    )
    if server_address and nameserver_owner is not None and not has_ns_a and ":" not in server_address:
        lines.append(f"{nameserver_owner} {zone['ttl']} IN A {server_address}")
    if server_address and nameserver_owner is not None and not has_ns_aaaa and ":" in server_address:
        lines.append(f"{nameserver_owner} {zone['ttl']} IN AAAA {server_address}")
    for record in zone["records"]:
        data = record["content"]
        if record["kind"] in {"CNAME", "NS", "PTR"}:
            data += "."
        elif record["kind"] == "MX":
            priority, target = data.split(" ", 1)
            data = f"{priority} {target}."
        elif record["kind"] == "SRV":
            priority, weight, port, target = data.split(" ", 3)
            data = f"{priority} {weight} {port} {target}."
        elif record["kind"] == "TXT":
            data = bind_txt(data)
        lines.append(f"{record['owner']} {record['ttl']} IN {record['kind']} {data}")
    path = Path(directory) / f"auth-zone-{name.replace('.', '_')}.zone"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"zone": name, "file": str(path)}


def reload_managed_zones(directory, settings, health):
    """Atomically replace changed zone files, then ask Recursor to reload them.

    A failed reload restores the previous files. Existing DNS answers continue
    during health checks; only the short control command touches the resolver.
    """
    with TemporaryDirectory(prefix="managed-zone-") as temporary:
        replacements = []
        for zone in settings.get("authoritative_zones", []):
            if not any(record.get("health_check_port") is not None for record in zone.get("records", [])):
                continue
            staged = Path(write_authoritative_zone(temporary, zone,
                os.getenv("DNS_SECURITY_DNS_LAN_IP") or "127.0.0.1", health)["file"])
            current = Path(directory) / staged.name
            before, after = current.read_bytes(), staged.read_bytes()
            if before != after:
                replacements.append((current, before, after, zone))
        if not replacements:
            return False
        def atomic(path, payload):
            staged = path.with_name(path.name + ".health-next")
            try:
                staged.write_bytes(payload)
                staged.replace(path)
            finally:
                staged.unlink(missing_ok=True)
        try:
            for path, _, after, _ in replacements:
                atomic(path, after)
            command([*CONTROL, "reload-zones"], timeout=10)
        except CONFIG_ERRORS:
            for path, before, _, _ in replacements:
                atomic(path, before)
            try:
                command([*CONTROL, "reload-zones"], timeout=10)
            except CONFIG_ERRORS:
                pass
            raise
        for _, _, _, zone in replacements:
            for owner, kind in {(record["owner"], record["kind"]) for record in zone["records"]
                                if record.get("health_check_port") is not None}:
                domain = zone["name"] if owner == "@" else owner + "." + zone["name"]
                try:
                    command([*CONTROL, "wipe-cache", domain + "$"], timeout=5)
                except CONFIG_ERRORS as failure:
                    logs.append(f"Managed DNS cache flush failed for {domain} {kind}: {failure}")
        return True


def stage(directory, settings, journal_port=None, forwarder_address=None):
    directory = Path(directory)
    config = json.loads((BASE / "recursor.yml").read_text())
    unified = os.getenv("DNS_SECURITY_UNIFIED_INGRESS") == "1"
    if unified or any((settings or {}).get("client_transports", {}).get(mode) for mode in ("dot", "doh")):
        # Only the LAN DNS relay uses this loopback source address.
        config["incoming"]["proxy_protocol_from"] = ["127.0.0.2/32"]
    lan_ip = os.getenv("DNS_SECURITY_DNS_LAN_IP")
    if lan_ip:
        address = IPv4Address(lan_ip)
        network = IPv4Network(os.environ["DNS_SECURITY_DNS_LAN_NETWORK"])
        if not (network.is_private or network.prefixlen == 0) or not address.is_private or address.is_loopback or address not in network:
            raise ValueError("LAN DNS requires a private IPv4 address in the configured client subnet")
        if not unified:
            config["incoming"]["listen"].append(f"{address}:53")
        config["incoming"]["allow_from"].append(str(network))
    recursor = config["recursor"]
    script = (BASE / "policy.lua").read_text()
    policy = settings or {}
    for zone in policy.get("authoritative_zones", []):
        recursor.setdefault("auth_zones", []).append(
            write_authoritative_zone(directory, zone, lan_ip or "127.0.0.1")
        )
    blacklist = set(policy.get("blacklist", ["ads.example.org"]))
    blocklist_sources = defaultdict(set)
    try:
        feed_domains = json.loads(FEEDS.read_text()).get("sources", {})
    except FileNotFoundError:
        feed_domains = {}
    try:
        geo_prefixes = json.loads(GEO_PREFIXES.read_text()).get("countries", {})
    except FileNotFoundError:
        geo_prefixes = {}
    for feed in policy.get("feeds", []):
        if feed["enabled"]:
            domains = feed_domains.get(feed["url"], [])
            blacklist.update(domains)
            for domain in domains:
                blocklist_sources[domain].add(feed["name"])
    entries = []
    for domain in sorted(blacklist):
        names = blocklist_sources.get(domain)
        value = "{" + ", ".join(json.dumps(name, ensure_ascii=False) for name in sorted(names)) + "}" if names else "true"
        entries.append((domain, value))
    categories = defaultdict(list)
    for group in policy.get("categories", []):
        domains = set(group["domains"])
        subscription = group.get("subscription")
        if subscription and subscription["enabled"]:
            domains.update(feed_domains.get(subscription["url"], []))
        name = json.dumps(group["name"], ensure_ascii=False)
        blocks = "true" if group["block"] else "false"
        for domain in sorted(domains):
            categories[domain].append(f"{{name = {name}, block = {blocks}}}")
    groups = [(domain, "{" + ", ".join(matches) + "}") for domain, matches in categories.items()]
    allowed = [(domain, "true") for domain in policy.get("allowlist", [])]
    temporary = [(item["domain"], str(int(item["expires_at"]))) for item in policy.get("temporary_allowlist", [])]
    packet_exclusions = [
        (domain, "true") for domain in policy.get("cache", {}).get("packet_exclusions", [])
    ]
    records = defaultdict(list)
    for item in policy.get("local_records", []):
        address = item["address"]
        qtype = "AAAA" if ":" in address else "A"
        records[item["name"]].append(
            f"{{type = pdns.{qtype}, address = {json.dumps(address)}, ttl = {item['ttl']}}}"
        )
    local_entries = [(domain, "{" + ", ".join(answers) + "}") for domain, answers in records.items()]
    enabled = "true" if policy.get("blocking_enabled", True) else "false"
    dga = policy.get("dga", {})
    dga_enabled = bool(dga.get("enabled"))
    dga_review_threshold = float(dga.get("review_threshold", 0.85))
    dga_block_threshold = float(dga.get("block_threshold", 0.95))
    geo = policy.get("geo_blocking", {})
    geo_enabled = bool(geo.get("enabled"))
    geo_entries = []
    for country in geo.get("countries", []) if geo_enabled else []:
        ranges = geo_prefixes.get(country, {})
        masks = list(ranges.get("ipv4", [])) + list(ranges.get("ipv6", []))
        if not masks:
            continue
        geo_entries.append("do local group = newNMG()\n"
                           + "\n".join(
                               "group:addMasks({" + ",".join(json.dumps(value) for value in masks[offset:offset + 2048]) + "})"
                               for offset in range(0, len(masks), 2048)
                           )
                           + f"\ngeo_block_groups[{json.dumps(country)}] = group end")
    response = "REFUSED" if policy.get("blocking_response") == "refused" else "NXDOMAIN"
    rebinding = policy.get("rebinding", {})
    private_addresses = (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16", "::/128", "::1/128", "::ffff:0:0/96",
        "fc00::/7", "fe80::/10",
    )
    rebinding_masks = (
        "newNMG({" + ", ".join(map(json.dumps, private_addresses)) + "})"
        if rebinding.get("enabled") else "nil"
    )
    rebinding_zones = [(zone, "true") for zone in rebinding.get("trusted_zones", [])]
    rule_entries = []
    client_groups = policy.get("client_groups", [])
    client_masks = sorted(
        ((ip_network(network), index) for index, group in enumerate(client_groups, 1) for network in group["networks"]),
        key=lambda entry: entry[0].prefixlen, reverse=True,
    )
    group_entries = [
        f'{{profile = {json.dumps(group["profile_id"])}, name = {json.dumps(group["name"], ensure_ascii=False)}}}'
        for group in client_groups
    ]
    mask_entries = [f'{{index = {index}, network = newNMG({{{json.dumps(str(network))}}})}}'
                    for network, index in client_masks]
    for rule in policy.get("rules", []):
        if not rule["enabled"] or (rule["action"] == "block" and enabled == "false"):
            continue
        networks = ", ".join(json.dumps(network) for network in rule["source_networks"])
        masks = f"newNMG({{{networks}}})" if networks else "nil"
        qtype = f"pdns.{rule['qtype']}" if rule["qtype"] else "nil"
        profile = json.dumps(rule["profile_id"]) if rule.get("profile_id") else "nil"
        rule_entries.append(
            f"{{name = {json.dumps(rule['name'], ensure_ascii=False)}, "
            f"kind = {json.dumps(rule['target_type'])}, target = {json.dumps(rule['target'], ensure_ascii=False)}, "
            f"action = {json.dumps(rule['action'])}, clients = {masks}, qtype = {qtype}, profile = {profile}}}"
        )
    (directory / "policy.lua").write_text(
        lua_shared_rows("blocked_suffixes", entries) + lua_shared_rows("category_suffixes", groups)
        + lua_table("temporary_suffixes", temporary)
        + lua_table("allowed_suffixes", allowed) + lua_table("local_records", local_entries)
        + lua_table("packet_cache_exclusions", packet_exclusions)
        + lua_table("rebinding_trusted_zones", rebinding_zones)
        + f"local rebinding_masks = {rebinding_masks}\n"
        + "local geo_block_groups = {}\n" + "\n".join(geo_entries) + "\n"
        + f"local geo_blocking_enabled = {'true' if geo_enabled else 'false'}\n"
        + f"local dga_enabled = {'true' if dga_enabled else 'false'}\n"
        + f"local dga_review_threshold = {json.dumps(dga_review_threshold)}\n"
        + f"local dga_block_threshold = {json.dumps(dga_block_threshold)}\n"
        + "local client_groups = {" + ",\n".join(group_entries) + "}\n"
        + "local client_masks = {" + ",\n".join(mask_entries) + "}\n"
        + "local user_rules = {" + ",\n".join(rule_entries) + "}\n"
        + f"local blocking_enabled = {enabled}\n"
        f"local blocked_rcode = pdns.{response}\n"
        + "local short_name_suffix = " + json.dumps((settings or {}).get("single_label_suffix", "")
                                                       if (settings or {}).get("single_label_forwarder") else "") + "\n"
        + script,
        encoding="utf-8",
    )
    recursor["lua_dns_script"] = str(directory / "policy.lua")
    if settings is not None:
        mode = settings.get("upstream_mode", "balanced")
        if mode not in {"balanced", "parallel"}:
            raise ValueError("Unsupported upstream mode")
        recursive = []
        authoritative = []
        unsigned = []
        rules = list(settings["forwarding"])
        if settings["upstreams"]:
            endpoints = settings["upstreams"]
            if mode == "parallel":
                if not forwarder_address:
                    raise ValueError("Parallel upstream forwarding is not running")
                host, port = forwarder_address.rsplit(":", 1)
                endpoints = [{"address": host, "port": int(port)}]
            rules.append({"zone": ".", "servers": endpoints, "recursive": True})
        for rule in rules:
            addresses = []
            for endpoint in rule["servers"]:
                address = endpoint["address"]
                addresses.append(
                    f"[{address}]:{endpoint['port']}" if ":" in address
                    else f"{address}:{endpoint['port']}"
                )
            destination = recursive if rule["recursive"] else authoritative
            destination.append({"zone": rule["zone"], "forwarders": addresses})
            if rule.get("unsigned_zone"):
                unsigned.append({"name": rule["zone"], "reason": "Local unsigned forwarding zone"})
        recursor["forward_zones_recurse"] = recursive
        recursor["forward_zones"] = authoritative
        if any(address.startswith("[") for zone in recursive + authoritative for address in zone["forwarders"]):
            config["outgoing"] = {"source_address": ["0.0.0.0", "::"]}
        if unsigned:
            config["dnssec"] = {"negative_trustanchors": unsigned}
        if journal_port and settings.get("log_queries", False):
            config["logging"]["protobuf_servers"] = [{
                "servers": [f"127.0.0.1:{journal_port}"],
                "async_connect": True,
                "max_queued_entries": 100,
                "log_queries": False,
                "log_responses": True,
                "export_types": ["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SPF", "SRV", "TXT",
                                 "HTTPS", "SVCB", "NAPTR"],
            }]
            config["logging"]["outgoing_protobuf_servers"] = [{
                "servers": [f"127.0.0.1:{journal_port}"],
                "async_connect": True,
                "max_queued_entries": 100,
                "log_queries": True,
                "log_responses": True,
                "export_types": ["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SPF", "SRV", "TXT",
                                 "HTTPS", "SVCB", "NAPTR"],
            }]
        cache = settings["cache"]
        config["packetcache"] = {"disable": not cache["packet_enabled"], "max_entries": cache["packet_entries"], "negative_ttl": cache.get("negative_ttl", 60)}
        config["recordcache"] = {
            "max_entries": cache["record_entries"],
            "max_ttl": cache.get("record_ttl", 86400),
            "refresh_on_ttl_perc": cache.get("refresh_on_ttl_perc", 0),
            "serve_stale_extensions": cache.get("serve_stale_seconds", 0) // 30,
        }
    (directory / "recursor.yml").write_text(json.dumps(config))
    args = ["pdns_recursor", f"--config-dir={directory}", "--daemon=no"]
    if settings is None:
        args.extend(sys.argv[1:])
    command([*args, "--config=check"], timeout=20)
    return args


def launch(args):
    process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    Thread(target=collect_output, args=(process,), daemon=True).start()
    deadline = monotonic() + 15
    while not stop.is_set() and monotonic() < deadline and process.poll() is None:
        try:
            command([*CONTROL, "ping"])
            return process
        except (RuntimeError, subprocess.TimeoutExpired):
            stop.wait(0.15)
    terminate(process)
    raise RuntimeError("Recursor did not become ready")


def launch_forwarder(directory, settings, journal=None, listen="127.0.0.1:0"):
    """Monitor default upstreams and serve queries in parallel mode."""
    if not settings or not settings.get("upstreams"):
        return None
    parallel = settings.get("upstream_mode", "balanced") == "parallel"
    path = Path(directory) / "upstreams.json"
    health_file = Path(directory) / "upstream-health.json"
    health_file.unlink(missing_ok=True)
    telemetry_token = token_hex(32)
    def endpoint_address(item):
        address, port = item["address"], item["port"]
        return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"

    payload = {
        "upstreams": [{
            "address": endpoint_address(item),
            "transport": item.get("transport", "auto"),
            "tls_name": item.get("tls_name", ""),
            "doh_path": item.get("doh_path", "/dns-query"),
            "priority": item.get("priority", "primary"),
        } for item in settings["upstreams"]],
        "health_file": str(health_file),
        # Leave time for the local response before Recursor's 1500ms deadline.
        "timeout_ms": 1200,
        "telemetry": getattr(journal, "telemetry_address", "") if parallel and settings.get("log_queries") else "",
        "telemetry_token": telemetry_token,
    }
    if parallel and settings.get("single_label_forwarder") and not settings.get("single_label_suffix"):
        payload["single_label_forwarder"] = endpoint_address(settings["single_label_forwarder"])
    path.write_text(json.dumps(payload))
    path.chmod(0o600)
    args = [str(BASE / "upstream-forwarder"), "--config", str(path), "--listen", listen]
    process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        ready, _, _ = select.select([process.stdout], [], [], 5)
        if not ready:
            raise RuntimeError("Parallel upstream forwarder did not become ready")
        line = process.stdout.readline()
        try:
            address = json.loads(line)["listen"]
            host, port = address.rsplit(":", 1)
            if host != "127.0.0.1" or not 1024 <= int(port) <= 65535:
                raise ValueError("invalid listen endpoint")
        except (ValueError, TypeError, KeyError) as failure:
            raise RuntimeError("Parallel upstream forwarder startup failed: " + line.strip()[-500:]) from failure
        process.forwarder_address = address
        process.forwarder_telemetry_token = telemetry_token
        process.forwarder_settings = settings
        Thread(target=collect_output, args=(process,), daemon=True).start()
        return process
    except CONFIG_ERRORS:
        terminate(process)
        raise


def terminate(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def read_snapshot(path):
    snapshot = json.loads(path.read_text())
    if not isinstance(snapshot, dict) or not snapshot.get("revision"):
        raise ValueError("Invalid DNS settings revision")
    if not isinstance(snapshot.get("settings"), dict):
        raise ValueError("Missing DNS configuration")
    return snapshot


def write_json(path, data):
    pending = path.with_suffix(".tmp")
    pending.write_text(json.dumps(data))
    pending.replace(path)


def cache_flush(previous):
    try:
        request = json.loads(FLUSH.read_text())
    except (FileNotFoundError, ValueError):
        return previous
    if not isinstance(request, dict) or not isinstance(request.get("id"), str):
        return previous
    if previous and request["id"] == previous["id"]:
        return previous
    domain = request.get("domain")
    error = None
    if (not isinstance(domain, str) or len(domain) > 253
            or any(DOMAIN_LABEL.fullmatch(label) is None for label in domain.split("."))):
        error = "Invalid cache flush domain"
    else:
        try:
            command([*CONTROL, "wipe-cache", domain + "$"])
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as failure:
            error = str(failure)
    return {"id": request["id"], "error": error}


def dns_probe(previous):
    """Operator diagnostic; it never participates in the DNS query hot path."""
    try:
        request = json.loads(PROBE.read_text())
    except (FileNotFoundError, ValueError):
        return previous
    if not isinstance(request, dict):
        return previous
    identifier = request.get("id")
    if not isinstance(identifier, str) or not re.fullmatch(r"[a-f0-9]{32}", identifier) or identifier == previous:
        return previous
    result = {"id": identifier}
    try:
        name = request["name"]
        if (not isinstance(name, str) or len(name) > 253
                or (name != '.' and any(re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", label) is None for label in name.rstrip('.').split('.')))
                or request.get("qtype") not in {"A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT", "HTTPS", "SVCB"}
                or request.get("transport") not in {"udp", "tcp"}
                or not isinstance(request.get("created_at"), (int, float))
                or not 0 <= time() - request["created_at"] <= 15):
            raise ValueError("Invalid or expired DNS diagnostic request")
        args = [str(BASE / "upstream-forwarder"), "--probe", name,
                "--qtype", request["qtype"], "--transport", request["transport"]]
        if request.get("dnssec") is True:
            args.append("--probe-dnssec")
        output = command(args, timeout=7)
        result["result"] = json.loads(output)
    except CONFIG_ERRORS:
        result["error"] = "dns_lookup_failed"
    try:
        write_json(STATUS.with_name("dns-probe.json"), result)
    except OSError:
        return previous
    return identifier


def publish(revision, attempted, error, running, cache_operation, *, stopped=False, upstream_health=None):
    stats = {}
    if running:
        try:
            for line in command([*CONTROL, "get-all"]).splitlines():
                fields = line.split()
                if len(fields) == 2 and fields[0] in STATS and fields[1].isdigit():
                    stats[fields[0]] = int(fields[1])
        except (RuntimeError, subprocess.TimeoutExpired):
            pass
    status = {
        "updated_at": time(),
        "state": "offline" if stopped else "error" if error else "running" if running else "starting",
        "revision": revision,
        "attempted_revision": attempted,
        "error": error,
        "stats": stats,
        "logs": list(logs),
        "cache_operation": cache_operation,
        "upstream_health": upstream_health or [],
    }
    write_json(STATUS, status)


def initial_upstream_settings():
    for argument in reversed(sys.argv[1:]):
        if not argument.startswith("--forward-zones-recurse="):
            continue
        for assignment in argument.partition("=")[2].split(","):
            zone, _, values = assignment.strip().partition("=")
            if zone != ".":
                continue
            upstreams = []
            for value in values.split(";"):
                address, port = value.strip(), 53
                try:
                    address = str(ip_address(address))
                except ValueError:
                    address, _, port = address.rpartition(":")
                    address = str(ip_address(address.strip("[]")))
                    port = int(port)
                upstreams.append({"address": address, "port": port})
            return {"upstreams": upstreams, "upstream_mode": "balanced"}
        break
    return None


def activate(snapshot, process=None, journal=None):
    directory = TemporaryDirectory(prefix="recursor-")
    forwarder = None
    try:
        port = journal.server_address[1] if journal is not None else None
        parallel = (snapshot["settings"] or {}).get("upstream_mode") == "parallel"
        try:
            monitor_settings = snapshot["settings"] if snapshot["settings"] is not None else initial_upstream_settings()
            forwarder = launch_forwarder(directory.name, monitor_settings, journal)
        except CONFIG_ERRORS as failure:
            if parallel:
                raise
            logs.append(f"Upstream monitor could not start: {failure}")
        endpoint = forwarder.forwarder_address if parallel and forwarder is not None else None
        args = stage(directory.name, snapshot["settings"], port, endpoint)
        terminate(process)
        started = launch(args)
        if journal is not None:
            journal.set_enabled(bool((snapshot["settings"] or {}).get("log_queries")), snapshot["revision"],
                                forwarder_address=endpoint,
                                telemetry_token=forwarder.forwarder_telemetry_token if forwarder else None)
    except CONFIG_ERRORS:
        terminate(forwarder)
        directory.cleanup()
        raise
    return directory, args, started, forwarder


def recover(journal):
    try:
        snapshot = read_snapshot(LAST_GOOD)
        return snapshot["revision"], activate(snapshot, journal=journal)
    except FileNotFoundError:
        pass
    except CONFIG_ERRORS as failure:
        print(f"Could not recover last applied DNS settings: {failure}", file=sys.stderr, flush=True)
    return INITIAL["revision"], activate(INITIAL, journal=journal)


def spool_batch_limit():
    try:
        limit = int(os.getenv("DNS_SECURITY_ANALYTICS_SPOOL_BATCHES", SPOOL_BATCH_LIMIT))
    except ValueError:
        return SPOOL_BATCH_LIMIT
    return min(MAX_SPOOL_BATCH_LIMIT, max(1, limit))


def publish_queries(journal):
    snapshot = journal.snapshot() if journal else {"updated_at": time(), "enabled": False, "events": []}
    snapshot["spool_limit"] = spool_batch_limit()
    try:
        write_json(QUERIES, snapshot)
    except OSError as failure:
        # Query telemetry is optional. A failed snapshot must not stop DNS.
        print(f"Could not publish query journal: {failure}", file=sys.stderr, flush=True)


def publish_analytics(journal, *, full_batches_only=False):
    if journal is None:
        return
    try:
        events = journal.peek_pending(SPOOL_BATCH_SIZE)
        if not events or (full_batches_only and len(events) < SPOOL_BATCH_SIZE):
            return
        SPOOL.mkdir(mode=0o700, exist_ok=True)
        available = spool_batch_limit() - sum(1 for _ in SPOOL.glob("*.json"))
        for index in range(available):
            if index:
                events = journal.peek_pending(SPOOL_BATCH_SIZE)
            if not events or (full_batches_only and len(events) < SPOOL_BATCH_SIZE):
                break
            write_json(SPOOL / f"{time():020.6f}-{uuid4().hex}.json", events)
            journal.ack_pending(events)
    except OSError as failure:
        print(f"Could not spool DNS analytics: {failure}", file=sys.stderr, flush=True)


def main():
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    process = None
    forwarder = None
    active_dir = None
    active_args = None
    revision = None
    attempted = None
    error = None
    forwarder_error = None
    forwarder_restart_at = 0
    cache_operation = None
    probe_operation = None
    health = None
    health_applied = None
    health_error = None
    next_health_reload = 0
    active_settings = None
    inspected = None
    next_status = 0
    try:
        journal = QueryJournal()
    except OSError as failure:
        print(f"Could not open query journal listener: {failure}", file=sys.stderr, flush=True)
        journal = None
    try:
        publish(revision, attempted, error, False, cache_operation)
        publish_queries(journal)
        while not stop.is_set():
            try:
                metadata = CONFIG.stat()
                version = (metadata.st_ino, metadata.st_mtime_ns)
            except FileNotFoundError:
                version = ("initial",)
            try:
                feed_version = FEEDS.stat().st_ino
            except FileNotFoundError:
                feed_version = None
            try:
                geo_version = (GEO_PREFIXES.stat().st_ino, GEO_PREFIXES.stat().st_mtime_ns)
            except FileNotFoundError:
                geo_version = None
            fingerprint = (version, feed_version, geo_version)
            if fingerprint != inspected:
                inspected = fingerprint
                attempted = None
                try:
                    requested = read_snapshot(CONFIG) if version != ("initial",) else INITIAL
                    attempted = requested["revision"]
                    directory, args, started, next_forwarder = activate(requested, process, journal)
                except CONFIG_ERRORS as failure:
                    error = str(failure)
                    if stop.is_set():
                        break
                    if process is None:
                        revision, (active_dir, active_args, process, forwarder) = recover(journal)
                        try:
                            active_settings = read_snapshot(LAST_GOOD)["settings"]
                        except FileNotFoundError:
                            active_settings = {}
                        health = ManagedHealth(active_settings or {})
                        health_applied = health.snapshot()
                    elif process.poll() is not None and active_args:
                        process = launch(active_args)
                else:
                    terminate(forwarder)
                    if health:
                        health.close()
                    if active_dir:
                        active_dir.cleanup()
                    active_dir, active_args, process, forwarder = directory, args, started, next_forwarder
                    revision = attempted
                    active_settings = requested["settings"] or {}
                    health = ManagedHealth(active_settings)
                    health_applied = health.snapshot()
                    health_error = None
                    next_health_reload = 0
                    error = None
                    forwarder_error = None
                    forwarder_restart_at = 0
                    if requested["settings"] is not None:
                        write_json(LAST_GOOD, requested)
                    else:
                        LAST_GOOD.unlink(missing_ok=True)
                next_status = 0
            running = process is not None and process.poll() is None
            if (forwarder is not None and forwarder.poll() is not None
                    and monotonic() >= forwarder_restart_at):
                # Keep Recursor's forwarding endpoint stable across a helper
                # restart; its own DNS cache and policies remain available.
                endpoint = forwarder.forwarder_address
                forwarder_restart_at = monotonic() + 3
                try:
                    forwarder_settings = forwarder.forwarder_settings
                    restarted = launch_forwarder(active_dir.name, forwarder_settings, journal, listen=endpoint)
                    if restarted is None:
                        raise RuntimeError("Active parallel upstream configuration is missing")
                except CONFIG_ERRORS as failure:
                    forwarder_error = f"Parallel upstream forwarder could not restart: {failure}"
                    logs.append(forwarder_error)
                else:
                    forwarder = restarted
                    forwarder_error = None
                    if journal is not None and forwarder_settings.get("upstream_mode") == "parallel":
                        journal.set_enabled(bool(forwarder_settings.get("log_queries")), revision,
                                            forwarder_address=endpoint,
                                            telemetry_token=forwarder.forwarder_telemetry_token)
                    logs.append("Restarted parallel upstream forwarder")
                next_status = 0
            if not running and active_args:
                error = "Recursor exited unexpectedly"
                raise RuntimeError("Recursor exited unexpectedly")
            if running:
                probe_operation = dns_probe(probe_operation)
                result = cache_flush(cache_operation)
                if result is not cache_operation:
                    cache_operation = result
                    next_status = 0
                if health:
                    health.poll()
                    if (health.snapshot() != health_applied and monotonic() >= next_health_reload
                            and active_dir and active_settings):
                        next_health_reload = monotonic() + 15
                        try:
                            reload_managed_zones(active_dir.name, active_settings, health.healthy)
                        except CONFIG_ERRORS as failure:
                            health_error = str(failure)
                            logs.append("Managed DNS zone reload failed: " + health_error)
                        else:
                            health_applied = health.snapshot()
                            health_error = None
                        next_status = 0
            if monotonic() >= next_status:
                parallel = (active_settings or {}).get("upstream_mode") == "parallel"
                runtime_error = "; ".join(message for message in (error, forwarder_error if parallel else None) if message) or None
                upstream_health = []
                if forwarder is not None and forwarder.poll() is None and active_dir:
                    try:
                        rows = json.loads((Path(active_dir.name) / "upstream-health.json").read_bytes())
                        upstream_health = [row for row in rows if time() - row["checked_at"] <= 65]
                    except (OSError, ValueError, TypeError, KeyError):
                        pass
                publish(revision, attempted, runtime_error, running, cache_operation, upstream_health=upstream_health)
                publish_queries(journal)
                publish_analytics(journal)
                if health:
                    try:
                        write_json(HEALTH_STATUS, health.status(
                            applied=health.snapshot() == health_applied, error=health_error))
                    except OSError as failure:
                        logs.append(f"Could not publish managed DNS status: {failure}")
                next_status = monotonic() + 4
            else:
                # Drain bursts between status updates, without fragmenting quiet traffic.
                publish_analytics(journal, full_batches_only=True)
            stop.wait(0.5)
    finally:
        if health:
            health.close()
        terminate(process)
        terminate(forwarder)
        if active_dir:
            active_dir.cleanup()
        if journal:
            journal.set_enabled(False)
            journal.close()
            publish_analytics(journal)
        publish_queries(journal)
        runtime_error = "; ".join(message for message in (error, forwarder_error) if message) or None
        publish(revision, attempted, runtime_error, False, cache_operation, stopped=True)


if __name__ == "__main__":
    main()

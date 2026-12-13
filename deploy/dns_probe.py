"""Small read-only DNS probe shared by migration and isolated load checks."""
from __future__ import annotations

import secrets
import http.client
import socket
import ssl
import struct
from time import monotonic


def name_wire(name):
    labels = name.rstrip(".").encode("idna").split(b".") if name.rstrip(".") else []
    if any(not label or len(label) > 63 for label in labels) or sum(len(label) + 1 for label in labels) + 1 > 255:
        raise ValueError("invalid DNS name")
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


def read_name(packet, offset):
    labels, visited, end = [], set(), None
    for _ in range(128):
        if offset >= len(packet) or offset in visited:
            raise ValueError("invalid DNS name pointer")
        visited.add(offset)
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("truncated DNS pointer")
            end = end if end is not None else offset + 2
            offset = ((length & 63) << 8) | packet[offset + 1]
        elif length == 0:
            return ".".join(labels) + ".", end if end is not None else offset + 1
        elif length <= 63 and offset + length + 1 <= len(packet):
            labels.append(packet[offset + 1:offset + 1 + length].decode("ascii"))
            offset += length + 1
        else:
            raise ValueError("invalid DNS label")
    raise ValueError("too many DNS pointers")


def receive_exact(connection, size):
    value = bytearray()
    while len(value) < size:
        chunk = connection.recv(size - len(value))
        if not chunk:
            raise OSError("incomplete TCP DNS response")
        value.extend(chunk)
    return bytes(value)


def parse(packet, ident, name, kind):
    if len(packet) < 12:
        raise ValueError("short DNS response")
    response_id, flags, questions, answers, authority, extra = struct.unpack("!6H", packet[:12])
    if response_id != ident or not flags & 0x8000 or flags & 0x7800 or questions != 1:
        raise ValueError("DNS response does not match request")
    qname, offset = read_name(packet, 12)
    if offset + 4 > len(packet):
        raise ValueError("short DNS question")
    qtype, qclass = struct.unpack("!HH", packet[offset:offset + 4])
    expected_name = name.rstrip(".").encode("idna").decode("ascii").lower() + "."
    if qname.lower() != expected_name or qtype != kind or qclass != 1:
        raise ValueError("different DNS question")
    offset += 4
    # A truncated UDP message may end inside a record. Validate its identity
    # and question, then let the caller retry over TCP before parsing records.
    if flags & 0x200:
        return {"rcode": flags & 15, "aa": bool(flags & 0x400), "ra": bool(flags & 0x80),
                "ad": bool(flags & 0x20), "truncated": True, "records": [], "answers": answers}
    records = []
    for index in range(answers + authority + extra):
        owner, offset = read_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("short resource record")
        rtype, rclass, ttl, size = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        if offset + size > len(packet):
            raise ValueError("short resource data")
        data = packet[offset:offset + size]
        if rtype == 1 and size == 4:
            content = socket.inet_ntop(socket.AF_INET, data)
        elif rtype == 28 and size == 16:
            content = socket.inet_ntop(socket.AF_INET6, data)
        elif rtype in (2, 5, 12):
            content, name_end = read_name(packet, offset)
            if name_end != offset + size:
                raise ValueError("invalid resource name length")
        else:
            content = data.hex()
        records.append({"name": owner, "type": rtype, "ttl": ttl, "data": content,
                        "section": "answer" if index < answers else "authority" if index < answers + authority else "additional"})
        offset += size
    return {"rcode": flags & 15, "aa": bool(flags & 0x400), "ra": bool(flags & 0x80),
            "ad": bool(flags & 0x20), "truncated": bool(flags & 0x200), "records": records,
            "answers": answers}


def query_message(name, kind, recursive, ident):
    return struct.pack("!6H", ident, 0x100 if recursive else 0, 1, 0, 0, 0) + name_wire(name) + struct.pack("!HH", kind, 1)


def stream_exchange(connection, payload):
    connection.sendall(len(payload).to_bytes(2, "big") + payload)
    size = int.from_bytes(receive_exact(connection, 2), "big")
    return receive_exact(connection, size)


def encrypted_query(host, port, name, *, transport, kind=1, ca_file=None, timeout=3):
    """Probe DoT or DoH without retrying over unencrypted DNS."""
    if transport not in {"dot", "doh"}:
        raise ValueError("unsupported encrypted DNS transport")
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    ident = 0 if transport == "doh" else secrets.randbits(16)
    payload = query_message(name, kind, True, ident)
    started = monotonic()
    if transport == "dot":
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as connection:
                response = stream_exchange(connection, payload)
    else:
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        try:
            media = "application/dns-message"
            connection.request("POST", "/dns-query", payload, {"Content-Type": media, "Accept": media})
            reply = connection.getresponse()
            if reply.status != 200 or reply.headers.get_content_type() != media:
                raise ValueError(f"unexpected DoH response: HTTP {reply.status}")
            response = reply.read(65536)
            if len(response) > 65535:
                raise ValueError("oversized DoH response")
        finally:
            connection.close()
    result = parse(response, ident, name, kind)
    result["latency_ms"] = round((monotonic() - started) * 1000, 3)
    return result


def query(host, port, name, kind=1, *, tcp=False, recursive=True, timeout=3, tcp_fallback=True):
    ident = secrets.randbits(16)
    payload = query_message(name, kind, recursive, ident)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    started = monotonic()
    connection = socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    socket_setup_ms = (monotonic() - started) * 1000
    with connection:
        connection.settimeout(timeout)
        connection.connect((host, port))
        exchange_started = monotonic()
        if tcp:
            response = stream_exchange(connection, payload)
        else:
            connection.send(payload)
            response = connection.recv(65535)
        dns_exchange_ms = (monotonic() - exchange_started) * 1000
    result = parse(response, ident, name, kind)
    if result["truncated"] and not tcp and tcp_fallback:
        result = query(host, port, name, kind, tcp=True, recursive=recursive, timeout=timeout)
        socket_setup_ms += result["socket_setup_ms"]
        dns_exchange_ms += result["dns_exchange_ms"]
    result["socket_setup_ms"] = round(socket_setup_ms, 3)
    result["dns_exchange_ms"] = round(dns_exchange_ms, 3)
    result["latency_ms"] = round((monotonic() - started) * 1000, 3)
    return result


def main():
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Validate a DNS-over-TLS or DNS-over-HTTPS endpoint.")
    parser.add_argument("transport", choices=("dot", "doh"))
    parser.add_argument("host", help="DNS name or IP present in the server certificate")
    parser.add_argument("--port", type=int)
    parser.add_argument("--query", default="example.org")
    parser.add_argument("--ca-file", help="PEM file for an internal CA")
    args = parser.parse_args()
    port = args.port if args.port is not None else (853 if args.transport == "dot" else 443)
    if not 1 <= port <= 65535:
        parser.error("port must be between 1 and 65535")
    try:
        result = encrypted_query(args.host, port, args.query, transport=args.transport, ca_file=args.ca_file)
    except (OSError, ValueError, http.client.HTTPException) as error:
        parser.exit(1, f"{args.transport}: {error}\n")
    print(json.dumps(result, indent=2))
    return int(result["rcode"] != 0 or result["truncated"])


if __name__ == "__main__":
    raise SystemExit(main())

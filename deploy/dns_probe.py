"""Small read-only DNS probe shared by migration and isolated load checks."""
from __future__ import annotations

import secrets
import socket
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


def query(host, port, name, kind=1, *, tcp=False, recursive=True, timeout=3):
    ident = secrets.randbits(16)
    payload = struct.pack("!6H", ident, 0x100 if recursive else 0, 1, 0, 0, 0) + name_wire(name) + struct.pack("!HH", kind, 1)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    started = monotonic()
    connection = socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    socket_setup_ms = (monotonic() - started) * 1000
    with connection:
        connection.settimeout(timeout)
        connection.connect((host, port))
        exchange_started = monotonic()
        if tcp:
            connection.sendall(len(payload).to_bytes(2, "big") + payload)
            size = int.from_bytes(receive_exact(connection, 2), "big")
            response = receive_exact(connection, size)
        else:
            connection.send(payload)
            response = connection.recv(65535)
        dns_exchange_ms = (monotonic() - exchange_started) * 1000
    result = parse(response, ident, name, kind)
    if result["truncated"] and not tcp:
        result = query(host, port, name, kind, tcp=True, recursive=recursive, timeout=timeout)
        socket_setup_ms += result["socket_setup_ms"]
        dns_exchange_ms += result["dns_exchange_ms"]
    result["socket_setup_ms"] = round(socket_setup_ms, 3)
    result["dns_exchange_ms"] = round(dns_exchange_ms, 3)
    result["latency_ms"] = round((monotonic() - started) * 1000, 3)
    return result

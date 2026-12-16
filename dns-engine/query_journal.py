"""Bounded receiver for Recursor's length-prefixed PBDNSMessage stream.

Wire fields follow PowerDNS dnsmessage.proto. Downstream responses and correlated
upstream responses are collected to identify which servers answered each query.
"""

from collections import OrderedDict, deque
from datetime import UTC, datetime
from hmac import compare_digest
from ipaddress import ip_address
import json
import os
from math import isfinite
from secrets import token_hex
from socketserver import TCPServer, UDPServer, ThreadingMixIn, BaseRequestHandler
from threading import BoundedSemaphore, Lock, Thread
from time import monotonic, time

# Workers, TCP workers and housekeeping tasks can each open independent
# downstream and outgoing protobuf streams. Eight slots can reject valid
# streams in the default Recursor configuration; keep bounded headroom.
MAX_CONNECTIONS = 32
FRAME_TIMEOUT = 60
MAX_EVENTS = 100
MAX_PENDING_EVENTS = 2048
MAX_ANSWERS = 12
MAX_TAGS = 12
MAX_CORRELATIONS = 8192
FORWARDER_CORRELATION_TTL = 15
FORWARDER_SPOOL_GRACE = 0.5

QTYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 35: "NAPTR", 43: "DS", 46: "RRSIG", 47: "NSEC",
    48: "DNSKEY", 52: "TLSA", 64: "SVCB", 65: "HTTPS", 99: "SPF",
    255: "ANY", 257: "CAA",
}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
          4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH", 16: "BADVERS", 65536: "NETWORK_ERROR"}
TRANSPORTS = {1: "UDP", 2: "TCP", 3: "DoT", 4: "DoH", 5: "DNSCrypt/UDP", 6: "DNSCrypt/TCP", 7: "DoQ"}


def read_varint(data, offset):
    value = 0
    for shift in range(0, 70, 7):
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
    raise ValueError("oversized protobuf varint")


def read_fields(data, selected, repeated=None):
    repeated = repeated or {}
    fields = {}
    offset = 0
    while offset < len(data):
        key, offset = read_varint(data, offset)
        field, wire = divmod(key, 8)
        if not field:
            raise ValueError("invalid protobuf field")
        if wire == 0:
            value, offset = read_varint(data, offset)
        elif wire == 2:
            length, offset = read_varint(data, offset)
            end = offset + length
            if end > len(data):
                raise ValueError("truncated protobuf field")
            value = data[offset:end]
            offset = end
        elif wire in (1, 5):
            offset += 8 if wire == 1 else 4
            if offset > len(data):
                raise ValueError("truncated protobuf field")
            continue
        else:
            raise ValueError("unsupported protobuf wire type")
        if selected.get(field) != wire:
            continue
        if field in repeated:
            entries = fields.setdefault(field, [])
            if len(entries) < repeated[field]:
                entries.append(value)
        else:
            fields[field] = value
    return fields


def limited_text(value, limit):
    return value[:limit].decode("utf-8", errors="replace")


def qtype(value):
    return QTYPES.get(value, f"TYPE{value}")


def read_answer(data):
    rr = read_fields(data, {1: 2, 2: 0, 4: 0, 5: 2})
    kind = rr.get(2)
    value = rr.get(5)
    if kind is None or value is None:
        return None
    if (kind == 1 and len(value) == 4) or (kind == 28 and len(value) == 16):
        rendered = str(ip_address(value))
    else:
        rendered = limited_text(value, 512)
    return {"name": limited_text(rr.get(1, b""), 253), "type": qtype(kind),
            "data": rendered, "ttl": rr.get(4)}


def decode_response(data):
    message = read_fields(data, {1: 0, 2: 2, 5: 0, 6: 2, 7: 2, 9: 0, 10: 0, 12: 2, 13: 2, 26: 0, 27: 0})
    if message.get(1) != 2 or not {6, 9, 12, 13} <= message.keys():
        return None
    question = read_fields(message[12], {1: 2, 2: 0})
    response = read_fields(message[13], {1: 0, 2: 2, 3: 2, 4: 2, 5: 0, 6: 0},
                           {2: MAX_ANSWERS, 4: 196})
    if not {1, 2} <= question.keys() or 1 not in response:
        return None
    seconds = message[9]
    usecs = message.get(10, 0)
    when = datetime.fromtimestamp(seconds, UTC).replace(microsecond=usecs)
    latency = None
    if 5 in response:
        elapsed = (seconds - response[5]) * 1_000_000 + usecs - response.get(6, 0)
        if elapsed >= 0:
            latency = elapsed / 1000
    answers = [answer for value in response.get(2, []) if (answer := read_answer(value)) is not None]
    tags = [limited_text(tag, 128) for tag in response.get(4, [])]
    tags.sort(key=lambda tag: not tag.startswith((
        "dns-security:rule:allow:", "dns-security:rule:block:", "dns-security:rule:monitor:",
        "dns-security:client-group:",
    )))
    return {
        "time": when.isoformat(timespec="microseconds"),
        "client": str(ip_address(message[6])),
        "resolver": str(ip_address(message[7])) if 7 in message else None,
        "name": limited_text(question[1], 253),
        "qtype": qtype(question[2]),
        "rcode": RCODES.get(response[1], f"RCODE{response[1]}"),
        "answers": answers,
        "latency_ms": latency,
        "transport": TRANSPORTS.get(message.get(5)),
        "policy": limited_text(response.get(3, b""), 128) or None,
        "tags": tags[:MAX_TAGS],
        "cache_hit": bool(message[26]) if 26 in message else None,
        "outgoing_queries": message.get(27),
        "initial_request_id": message.get(2),
    }


def decode_upstream_response(data):
    message = read_fields(data, {1: 0, 7: 2, 9: 0, 10: 0, 13: 2, 16: 2})
    response = read_fields(message[13], {1: 0, 5: 0, 6: 0}) if 13 in message else {}
    if (message.get(1) != 4 or 7 not in message or len(message.get(16, b"")) != 16
            or response.get(1) == 65536):
        return None
    try:
        elapsed = None
        if 9 in message and 5 in response:
            elapsed_us = ((message[9] - response[5]) * 1_000_000
                          + message.get(10, 0) - response.get(6, 0))
            if elapsed_us >= 0:
                elapsed = elapsed_us / 1000
        return message[16], str(ip_address(message[7])), elapsed
    except ValueError:
        return None


def decode_forwarder_exchange(data):
    """Read the wire identity from outgoing protobuf messages, without guessing by name."""
    message = read_fields(data, {1: 0, 2: 2, 5: 0, 7: 2, 9: 0, 10: 0, 11: 0,
                                 12: 2, 13: 2, 16: 2, 21: 0})
    if (message.get(1) not in (3, 4) or len(message.get(16, b"")) != 16
            or len(message.get(2, b"")) != 16 or not {7, 11, 12, 21} <= message.keys()):
        return None
    question = read_fields(message[12], {1: 2, 2: 0, 3: 0})
    if not {1, 2} <= question.keys():
        return None
    response = read_fields(message[13], {5: 0, 6: 0}) if 13 in message else {}
    seconds = response.get(5, message.get(9, 0))
    usecs = response.get(6, message.get(10, 0))
    return {
        "server": str(ip_address(message[7])), "port": message[21],
        "request_id": message[16], "message_id": message[2],
        "wire_key": (message[11], limited_text(question[1], 254).lower(), question[2],
                     question.get(3, 1), TRANSPORTS.get(message.get(5))),
        "started_at_unix_us": seconds * 1_000_000 + usecs,
    }


def receive(connection, size):
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


class ResponseHandler(BaseRequestHandler):
    def handle(self):
        while True:
            try:
                # PowerDNS keeps one stream per worker. Quiet workers can go
                # hours between messages. Time out only incomplete frames.
                self.request.settimeout(None)
                header = self.request.recv(2)
                if not header:
                    return
                self.request.settimeout(FRAME_TIMEOUT)
                if len(header) == 1:
                    second = receive(self.request, 1)
                    if not second:
                        return
                    header += second
                length = int.from_bytes(header, "big")
                if not length:
                    return
                payload = receive(self.request, length)
                if not payload:
                    return
            except OSError:
                return
            try:
                exchange = decode_forwarder_exchange(payload)
                if exchange is not None and self.server.record_forwarder_exchange(exchange):
                    continue
                upstream = decode_upstream_response(payload)
                if upstream is not None:
                    if not self.server.is_forwarder_response(payload):
                        self.server.record_upstream(upstream)
                    continue
                event = decode_response(payload)
            except (IndexError, ValueError, OverflowError, OSError):
                continue
            if event is not None:
                self.server.record(event)


class ForwarderTelemetryHandler(BaseRequestHandler):
    def handle(self):
        data, _ = self.request
        if len(data) > 2048:
            return
        try:
            self.server.journal.record_forwarder_result(json.loads(data))
        except (ValueError, TypeError, OverflowError):
            return


class QueryJournal(ThreadingMixIn, TCPServer):
    daemon_threads = True
    request_queue_size = MAX_CONNECTIONS

    def __init__(self):
        self.lock = Lock()
        self.slots = BoundedSemaphore(MAX_CONNECTIONS)
        self.enabled = False
        self.events = deque(maxlen=MAX_EVENTS)
        self.analytics_enabled = os.getenv("DNS_SECURITY_ANALYTICS") != "disabled"
        self.dropped_events = 0
        self.pending = deque(maxlen=MAX_PENDING_EVENTS)
        self.upstream_by_request = OrderedDict()
        self.events_by_request = OrderedDict()
        self.pending_by_request = OrderedDict()
        self.forwarder_address = None
        self.forwarder_queries = OrderedDict()
        self.forwarder_results = OrderedDict()
        self.forwarder_extra_queries = OrderedDict()
        self.telemetry_token = token_hex(32)
        self.telemetry_server = None
        self.telemetry_address = None
        # A kernel-selected port avoids conflicts on the host's loopback interface.
        super().__init__(("127.0.0.1", 0), ResponseHandler)
        self.thread = Thread(target=self.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True)
        self.thread.start()
        try:
            self.telemetry_server = UDPServer(("127.0.0.1", 0), ForwarderTelemetryHandler)
        except OSError:
            # Endpoint attribution is optional and cannot stop DNS.
            pass
        else:
            self.telemetry_server.journal = self
            self.telemetry_address = "127.0.0.1:" + str(self.telemetry_server.server_address[1])
            self.telemetry_thread = Thread(target=self.telemetry_server.serve_forever,
                                           kwargs={"poll_interval": 0.25}, daemon=True)
            self.telemetry_thread.start()

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def set_enabled(self, enabled, revision="initial", forwarder_address=None, telemetry_token=None):
        with self.lock:
            self.enabled = enabled
            self.revision = revision
            self.telemetry_token = telemetry_token or token_hex(32)
            self.upstream_by_request.clear()
            self.events_by_request.clear()
            self.pending_by_request.clear()
            self.forwarder_queries.clear()
            self.forwarder_results.clear()
            self.forwarder_extra_queries.clear()
            if forwarder_address:
                host, _, port = forwarder_address.rpartition(":")
                self.forwarder_address = (str(ip_address(host.strip("[]"))), int(port))
            else:
                self.forwarder_address = None
            if not enabled:
                self.events.clear()

    def record(self, event):
        with self.lock:
            if self.enabled:
                request_id = event.pop("initial_request_id", None)
                if request_id is not None:
                    if isinstance(event.get("outgoing_queries"), int):
                        event["outgoing_queries"] += self.forwarder_extra_queries.get(request_id, 0)
                    upstreams = self.upstream_by_request.get(request_id, [])
                    event["upstream_servers"] = list(dict.fromkeys(server for server, _ in upstreams))
                    event["upstream_latency_ms"] = [
                        round(sum(latency for candidate, latency in upstreams
                                  if candidate == server and latency is not None)
                              / sum(1 for candidate, latency in upstreams
                                    if candidate == server and latency is not None), 3)
                        if any(candidate == server and latency is not None for candidate, latency in upstreams)
                        else 0.0
                        for server in event["upstream_servers"]
                    ]
                    self.upstream_by_request[request_id] = upstreams
                    self.upstream_by_request.move_to_end(request_id)
                    while len(self.upstream_by_request) > MAX_CORRELATIONS:
                        self.upstream_by_request.popitem(last=False)
                else:
                    event["upstream_servers"] = []
                    event["upstream_latency_ms"] = []
                self.events.appendleft(event)
                pending = {**event, "revision": self.revision}
                # Helper UDP telemetry and the protobuf streams are independent.
                # Hold the last half second of parallel events before durable
                # spooling so a late winner can update the same analytics row.
                ready_at = monotonic() + FORWARDER_SPOOL_GRACE if self.forwarder_address and event.get("outgoing_queries") != 0 else 0
                if self.analytics_enabled:
                    if len(self.pending) == MAX_PENDING_EVENTS:
                        self.dropped_events += 1
                    self.pending.append((ready_at, pending))
                if request_id is not None:
                    self.events_by_request[request_id] = event
                    self.pending_by_request[request_id] = pending
                    self.events_by_request.move_to_end(request_id)
                    self.pending_by_request.move_to_end(request_id)
                    while len(self.events_by_request) > MAX_CORRELATIONS:
                        expired, _ = self.events_by_request.popitem(last=False)
                        self.pending_by_request.pop(expired, None)

    def _expire_forwarder_correlations(self):
        now = monotonic()
        for index in (self.forwarder_queries, self.forwarder_results):
            while index and (next(iter(index.values()))[0] <= now or len(index) > MAX_CORRELATIONS):
                index.popitem(last=False)

    def is_forwarder_response(self, data):
        message = read_fields(data, {7: 2, 21: 0})
        if 7 not in message:
            return False
        with self.lock:
            if self.forwarder_address is None:
                return False
            host, port = self.forwarder_address
            return str(ip_address(message[7])) == host and message.get(21, port) == port

    def _matched_forwarder_result(self, key):
        query = self.forwarder_queries.get(key)
        result = self.forwarder_results.get(key)
        if not query or not result or query[1] is None:
            return None
        _, exchange, _ = query
        _, event = result
        # Protobuf and helper timestamps are both taken on this host. Refuse a
        # reused wire ID or an unrelated late result instead of attributing it.
        delta = event["started_at_unix_us"] - exchange["started_at_unix_us"]
        if not -100_000 <= delta <= 500_000:
            return None
        self.forwarder_queries[key] = (query[0], exchange, True)
        self.forwarder_results.pop(key, None)
        request_id = exchange["request_id"]
        extra_queries = max(0, event.get("attempted_queries", 1) - 1)
        if extra_queries:
            self.forwarder_extra_queries[request_id] = self.forwarder_extra_queries.get(request_id, 0) + extra_queries
            self.forwarder_extra_queries.move_to_end(request_id)
            while len(self.forwarder_extra_queries) > MAX_CORRELATIONS:
                self.forwarder_extra_queries.popitem(last=False)
            for index in (self.events_by_request, self.pending_by_request):
                row = index.get(request_id)
                if row is not None and isinstance(row.get("outgoing_queries"), int):
                    row["outgoing_queries"] += extra_queries
        return (exchange["request_id"], event["winner"], event["latency_ms"]) if event["winner"] else None

    def record_forwarder_exchange(self, exchange):
        with self.lock:
            if (exchange["server"], exchange["port"]) != self.forwarder_address:
                return False
            if not self.enabled:
                return True
            self._expire_forwarder_correlations()
            key = exchange["wire_key"]
            previous = self.forwarder_queries.get(key)
            if previous is None:
                self.forwarder_queries[key] = (monotonic() + FORWARDER_CORRELATION_TTL, exchange, False)
            elif previous[1] is None:
                return True
            elif previous[1]["message_id"] != exchange["message_id"]:
                # Recursor does not export source ports. A simultaneous wire-ID
                # collision is ambiguous, so it must never produce a guessed winner.
                self.forwarder_queries[key] = (previous[0], None, False)
                self.forwarder_results.pop(key, None)
                return True
            elif previous[2]:
                return True
            result = self._matched_forwarder_result(key)
            if result:
                self._record_upstream(result)
            return True

    def record_forwarder_result(self, event):
        if (not isinstance(event, dict) or event.get("type") != "upstream_result"
                or not isinstance(event.get("token"), str)
                or not compare_digest(event["token"], self.telemetry_token)):
            return
        qname = event.get("qname")
        if not isinstance(qname, str) or len(qname) > 254 or not qname.endswith("."):
            return
        for field, maximum in (("id", 65535), ("qtype", 65535), ("qclass", 65535)):
            if type(event.get(field)) is not int or not 0 <= event[field] <= maximum:
                return
        if event.get("transport") not in ("UDP", "TCP"):
            return
        if type(event.get("started_at_unix_us")) is not int:
            return
        attempts = event.get("attempted_queries", 1)
        if type(attempts) is not int or not 0 <= attempts <= 256:
            return
        if abs(time() * 1_000_000 - event["started_at_unix_us"]) > FORWARDER_CORRELATION_TTL * 1_000_000:
            return
        winner = event.get("winner", "")
        if winner:
            winner = str(ip_address(winner))
        elif winner != "":
            return
        elapsed = event.get("latency_ms")
        if not isinstance(elapsed, (int, float)) or not isfinite(elapsed) or not 0 <= elapsed < 60_000:
            return
        key = (event["id"], qname.lower(), event["qtype"], event["qclass"], event["transport"])
        with self.lock:
            if not self.enabled or self.forwarder_address is None:
                return
            self._expire_forwarder_correlations()
            query = self.forwarder_queries.get(key)
            if query is not None and (query[1] is None or query[2]):
                return
            if key in self.forwarder_results:
                # Duplicate/ambiguous observations do not identify an endpoint.
                self.forwarder_results[key] = (monotonic() + FORWARDER_CORRELATION_TTL, {**event, "winner": ""})
                return
            self.forwarder_results[key] = (monotonic() + FORWARDER_CORRELATION_TTL,
                                            {**event, "winner": winner, "latency_ms": float(elapsed)})
            result = self._matched_forwarder_result(key)
            if result:
                self._record_upstream(result)

    def record_upstream(self, result):
        if result is None:
            return
        with self.lock:
            if not self.enabled:
                return
            self._record_upstream(result)

    def _record_upstream(self, result):
        request_id, address, latency = result
        if address:
            timings = self.upstream_by_request.setdefault(request_id, [])
            if len(timings) < 32:
                timings.append((address, latency))
            self.upstream_by_request.move_to_end(request_id)
            while len(self.upstream_by_request) > MAX_CORRELATIONS:
                self.upstream_by_request.popitem(last=False)
            servers = list(dict.fromkeys(server for server, _ in timings))
            latencies = [
                round(sum(value for candidate, value in timings if candidate == server and value is not None)
                      / sum(1 for candidate, value in timings if candidate == server and value is not None), 3)
                if any(candidate == server and value is not None for candidate, value in timings)
                else 0.0
                for server in servers
            ]
            for index in (self.events_by_request, self.pending_by_request):
                event = index.get(request_id)
                if event is not None:
                    event["upstream_servers"] = servers
                    event["upstream_latency_ms"] = latencies
                    index.move_to_end(request_id)

    def take_pending(self, limit):
        with self.lock:
            rows = []
            now = monotonic()
            while self.pending and len(rows) < limit:
                if self.enabled and self.pending[0][0] > now:
                    break
                _, row = self.pending.popleft()
                rows.append(row)
            completed = {id(row) for row in rows}
            for request_id, row in list(self.pending_by_request.items()):
                if id(row) in completed:
                    self.pending_by_request.pop(request_id, None)
            return rows

    def peek_pending(self, limit):
        """Keep events in the bounded queue until their disk write succeeds."""
        with self.lock:
            rows = []
            now = monotonic()
            for ready_at, row in self.pending:
                if len(rows) >= limit or self.enabled and ready_at > now:
                    break
                rows.append(row)
            return rows

    def ack_pending(self, rows):
        with self.lock:
            completed = {id(row) for row in rows}
            self.pending = deque(((ready_at, row) for ready_at, row in self.pending
                                  if id(row) not in completed), maxlen=MAX_PENDING_EVENTS)
            for request_id, row in list(self.pending_by_request.items()):
                if id(row) in completed:
                    self.pending_by_request.pop(request_id, None)

    def snapshot(self):
        with self.lock:
            events = sorted(self.events, key=lambda event: event["time"], reverse=True)
            return {"updated_at": time(), "enabled": self.enabled, "events": events,
                    "dropped_events": self.dropped_events, "pending_events": len(self.pending)}

    def close(self):
        if self.telemetry_server is not None:
            self.telemetry_server.shutdown()
            self.telemetry_server.server_close()
        self.shutdown()
        self.server_close()

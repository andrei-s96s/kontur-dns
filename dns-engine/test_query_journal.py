"""Check that parallel-forwarder telemetry identifies real upstreams safely."""
import json
from ipaddress import ip_address
import socket
import time
import unittest
from unittest.mock import patch

from query_journal import QueryJournal, decode_forwarder_exchange


def varint(value):
    result = bytearray()
    while value > 127:
        result.append((value & 127) | 128)
        value >>= 7
    return bytes(result) + bytes([value])


def integer(field, value):
    return varint(field << 3) + varint(value)


def binary(field, value):
    return varint((field << 3) | 2) + varint(len(value)) + value


def outgoing(request_id=b"r" * 16, message_id=b"m" * 16, wire_id=42):
    now = int(time.time() * 1_000_000)
    return b"".join((
        integer(1, 3), binary(2, message_id), integer(5, 1),
        binary(7, ip_address("127.0.0.1").packed), integer(9, now // 1_000_000),
        integer(10, now % 1_000_000), integer(11, wire_id),
        binary(12, binary(1, b"example.org.") + integer(2, 1) + integer(3, 1)),
        binary(16, request_id), integer(21, 54545),
    ))


class ForwarderAttributionTests(unittest.TestCase):
    def setUp(self):
        self.journal = QueryJournal()
        self.addCleanup(self.journal.close)
        self.journal.set_enabled(True, "test", "127.0.0.1:54545")

    def telemetry(self, **overrides):
        return {
            "type": "upstream_result", "token": self.journal.telemetry_token,
            "id": 42, "qname": "example.org.", "qtype": 1, "qclass": 1,
            "transport": "UDP", "winner": "1.1.1.1", "latency_ms": 12.5,
            "started_at_unix_us": int(time.time() * 1_000_000), **overrides,
        }

    def response(self, request_id=b"r" * 16):
        self.journal.record({"initial_request_id": request_id, "time": "2026-12-04T16:00:00Z", "outgoing_queries": 1})
        return self.journal.snapshot()["events"][0]

    def spooled(self):
        with patch("query_journal.monotonic", return_value=time.monotonic() + 1):
            return self.journal.take_pending(1)[0]

    def test_helper_telemetry_can_precede_protobuf_and_updates_spooled_event(self):
        payload = outgoing()
        self.journal.record_forwarder_result(self.telemetry())
        event = self.response()
        self.assertEqual(event["upstream_servers"], [])
        self.assertTrue(self.journal.record_forwarder_exchange(decode_forwarder_exchange(payload)))
        self.assertEqual(event["upstream_servers"], ["1.1.1.1"])
        self.assertEqual(event["upstream_latency_ms"], [12.5])
        self.assertEqual(self.spooled()["upstream_servers"], ["1.1.1.1"])

    def test_wire_id_collisions_are_not_assigned_to_a_client(self):
        self.journal.record_forwarder_exchange(decode_forwarder_exchange(outgoing()))
        self.journal.record_forwarder_exchange(decode_forwarder_exchange(
            outgoing(request_id=b"s" * 16, message_id=b"n" * 16)))
        self.journal.record_forwarder_result(self.telemetry())
        self.assertEqual(self.response()["upstream_servers"], [])
        self.assertEqual(self.response(b"s" * 16)["upstream_servers"], [])

    def test_wrong_token_stale_and_nonmatching_results_do_not_assign_a_server(self):
        self.journal.record_forwarder_exchange(decode_forwarder_exchange(outgoing()))
        for event in (
            self.telemetry(token="wrong"), self.telemetry(id=43),
            self.telemetry(qtype=28), self.telemetry(transport="TCP"),
            self.telemetry(started_at_unix_us=int((time.time() - 60) * 1_000_000)),
        ):
            self.journal.record_forwarder_result(event)
        self.assertEqual(self.response()["upstream_servers"], [])

    def test_all_failed_has_no_winner_and_duplicate_frame_is_not_recorded_twice(self):
        exchange = decode_forwarder_exchange(outgoing())
        self.journal.record_forwarder_exchange(exchange)
        self.journal.record_forwarder_result(self.telemetry(winner=""))
        self.assertEqual(self.response()["upstream_servers"], [])
        self.journal.record_forwarder_exchange(exchange)
        self.journal.record_forwarder_result(self.telemetry())
        self.assertEqual(self.journal.snapshot()["events"][0]["upstream_servers"], [])

    def test_reconfiguration_clears_forwarder_identity(self):
        exchange = decode_forwarder_exchange(outgoing())
        self.journal.record_forwarder_exchange(exchange)
        self.journal.set_enabled(True, "next")
        self.journal.record_forwarder_result(self.telemetry())
        self.assertEqual(self.response()["upstream_servers"], [])
        self.assertFalse(self.journal.record_forwarder_exchange(exchange))

    def test_old_helper_result_is_rejected_after_reconfiguration(self):
        previous = self.telemetry()
        self.journal.set_enabled(True, "next", "127.0.0.1:54545")
        self.journal.record_forwarder_exchange(decode_forwarder_exchange(outgoing()))
        self.journal.record_forwarder_result(previous)
        self.assertEqual(self.response()["upstream_servers"], [])

    def test_fanout_attempts_update_live_and_spooled_query_count_once(self):
        event = self.response()
        exchange = decode_forwarder_exchange(outgoing())
        self.journal.record_forwarder_exchange(exchange)
        result = self.telemetry(attempted_queries=3)
        self.journal.record_forwarder_result(result)
        self.journal.record_forwarder_exchange(exchange)
        self.journal.record_forwarder_result(result)
        self.assertEqual(event["outgoing_queries"], 3)
        self.assertEqual(self.spooled()["outgoing_queries"], 3)

    def test_spool_waits_briefly_for_late_helper_telemetry(self):
        self.response()
        self.assertEqual(self.journal.take_pending(1), [])
        self.journal.record_forwarder_exchange(decode_forwarder_exchange(outgoing()))
        self.journal.record_forwarder_result(self.telemetry())
        self.assertEqual(self.spooled()["upstream_servers"], ["1.1.1.1"])

    def test_helper_address_without_wire_identity_or_port_is_never_an_upstream(self):
        payload = integer(1, 4) + binary(7, ip_address("127.0.0.1").packed) + binary(16, b"r" * 16)
        self.assertTrue(self.journal.is_forwarder_response(payload))
        self.assertTrue(self.journal.is_forwarder_response(payload + integer(21, 54545)))
        self.assertFalse(self.journal.is_forwarder_response(payload + integer(21, 54546)))

    def test_udp_receiver_and_protobuf_stream_work_together(self):
        payload = outgoing()
        with socket.create_connection(self.journal.server_address, timeout=1) as connection:
            connection.sendall(len(payload).to_bytes(2, "big") + payload)
            host, _, port = self.journal.telemetry_address.rpartition(":")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(json.dumps(self.telemetry()).encode(), (host, int(port)))
            deadline = time.monotonic() + 1
            while time.monotonic() < deadline:
                if self.journal.upstream_by_request.get(b"r" * 16):
                    break
                time.sleep(0.01)
        self.assertEqual(self.response()["upstream_servers"], ["1.1.1.1"])

    def test_idle_stream_survives_but_partial_frame_expires(self):
        with patch("query_journal.FRAME_TIMEOUT", 0.15), socket.create_connection(
                self.journal.server_address, timeout=2) as connection:
            for index in range(2):
                time.sleep(0.3)
                payload = outgoing(wire_id=100 + index, request_id=bytes([index]) * 16)
                header = len(payload).to_bytes(2, "big")
                connection.sendall(header[:1])
                time.sleep(0.01)
                connection.sendall(header[1:] + payload)
            connection.sendall(b"\x00")
            self.assertEqual(connection.recv(1), b"")
            self.assertEqual(len(self.journal.forwarder_queries), 2)

    def test_multiple_worker_and_housekeeping_streams_are_not_silently_dropped(self):
        connections = []
        try:
            for index in range(12):
                connection = socket.create_connection(self.journal.server_address, timeout=1)
                connections.append(connection)
                identity = bytes([index]) * 16
                payload = outgoing(request_id=identity, message_id=identity, wire_id=100 + index)
                connection.sendall(len(payload).to_bytes(2, "big") + payload)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline and len(self.journal.forwarder_queries) < 12:
                time.sleep(0.01)
            self.assertEqual(len(self.journal.forwarder_queries), 12)
        finally:
            for connection in connections:
                connection.close()


if __name__ == "__main__":
    unittest.main()
